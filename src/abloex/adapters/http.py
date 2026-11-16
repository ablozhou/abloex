"""HTTP adapter with host-selected static credentials or a trusted authenticator."""

import hashlib
import logging
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

from ..models import Permission, Principal, SecurityError
from ..security_logger import log_security_event
from ..service import AbloEx
from .body_limit import RequestBodyLimit


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class PermissionRequest(RequestModel):
    tool: str = Field(min_length=1, max_length=256)
    resource: str = Field(min_length=1, max_length=256)


class TaskRequest(RequestModel):
    project_id: str = Field(min_length=1, max_length=256)
    title: str = Field(min_length=1, max_length=2000)
    permissions: list[PermissionRequest] = Field(min_length=1, max_length=100)
    max_calls: StrictInt = Field(default=10, ge=1)
    max_units: StrictInt = Field(default=1000, ge=0)
    ttl_seconds: StrictInt = Field(default=3600, ge=1)
    delegation_depth: StrictInt = Field(default=2, ge=0)


class DelegationRequest(RequestModel):
    target: str = Field(min_length=1, max_length=256)
    permissions: list[PermissionRequest] = Field(min_length=1, max_length=100)
    max_calls: StrictInt = Field(ge=1)
    max_units: StrictInt = Field(ge=0)
    ttl_seconds: StrictInt = Field(default=300, ge=1)
    delegation_depth: StrictInt = Field(default=0, ge=0)


class ActionRequest(RequestModel):
    grant_id: str = Field(min_length=1, max_length=256)
    tool: str = Field(min_length=1, max_length=256)
    resource: str = Field(min_length=1, max_length=256)
    arguments: dict
    idempotency_key: str = Field(min_length=1, max_length=256)
    expected_version: StrictInt | None = Field(default=None, ge=1)


class ApprovalRequest(RequestModel):
    approve: StrictBool
    expected_version: StrictInt = Field(ge=1)


def create_app(
    service: AbloEx,
    credentials: dict[str, Principal] | None = None,
    *,
    authenticator=None,
    delegates: dict[str, Principal] | None = None,
) -> FastAPI:
    if (credentials is None) == (authenticator is None):
        raise ValueError("Select exactly one credential mode")
    if credentials is not None and (
        not credentials
        or any(not isinstance(token, str) or len(token) < 32 for token in credentials)
    ):
        raise ValueError("Configure nonempty bearer credentials of at least 32 characters")
    if any(not isinstance(p, Principal) for p in (credentials or {}).values()):
        raise ValueError("Credentials must bind trusted Principal instances")
    registry = {
        hashlib.sha256(token.encode()).digest(): principal
        for token, principal in (credentials or {}).items()
    }
    targets = dict(delegates or {})
    bearer = HTTPBearer(auto_error=False)
    app = FastAPI(title="AbloEx development gateway", version="0.3.0")
    app.add_middleware(RequestBodyLimit)

    def authenticate(credential: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        if credential is None or len(credential.credentials) > 16384:
            service.observers.emit(
                "OPERATION_FINISHED", "authenticate", "denied", reason="AUTHENTICATION_FAILED"
            )
            log_security_event("AUTH_FAILURE", level=logging.WARNING, reason="MISSING_OR_TOO_LARGE")
            raise HTTPException(
                401, "Authentication required", headers={"WWW-Authenticate": "Bearer"}
            )
        try:
            principal = (
                authenticator.authenticate(credential.credentials)
                if authenticator
                else registry.get(hashlib.sha256(credential.credentials.encode()).digest())
            )
        except SecurityError:
            principal = None
        if not isinstance(principal, Principal):
            service.observers.emit(
                "OPERATION_FINISHED", "authenticate", "denied", reason="AUTHENTICATION_FAILED"
            )
            log_security_event("AUTH_FAILURE", level=logging.WARNING, reason="INVALID_TOKEN")
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
        return principal

    @app.exception_handler(SecurityError)
    async def denied(request, exc):
        log_security_event(
            "SECURITY_ERROR", level=logging.WARNING, error_code=exc.code, path=request.url.path
        )
        status = 404 if exc.code == "NOT_FOUND" else 403
        if exc.code in {"IDEMPOTENCY_CONFLICT", "APPROVAL_CONFLICT", "ALREADY_DISPATCHED"}:
            status = 409
        elif exc.code.startswith("INVALID_") or exc.code == "ARGUMENTS_TOO_LARGE":
            status = 422
        return JSONResponse(
            {"error": exc.code}, status_code=status, headers={"Cache-Control": "no-store"}
        )

    @app.middleware("http")
    async def security_middleware(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.post("/v1/tasks", status_code=201)
    def create_task(body: TaskRequest, principal: Principal = Depends(authenticate)):
        args = body.model_dump(exclude={"permissions", "project_id", "title"})
        return service.create_task(
            principal,
            body.project_id,
            body.title,
            [Permission(**p.model_dump()) for p in body.permissions],
            **args,
        )

    @app.get("/v1/tasks/{task_id}")
    def get_task(task_id: str, principal: Principal = Depends(authenticate)):
        return service.get_task(principal, task_id)

    @app.post("/v1/tasks/{task_id}/cancel")
    def cancel(task_id: str, principal: Principal = Depends(authenticate)):
        return service.cancel_task(principal, task_id)

    @app.get("/v1/tasks/{task_id}/events")
    def events(task_id: str, principal: Principal = Depends(authenticate)):
        return service.audit(principal, task_id)

    @app.get("/v1/tasks/{task_id}/verify-audit")
    def verify_events(task_id: str, principal: Principal = Depends(authenticate)):
        return service.verify_audit(principal, task_id)

    @app.post("/v1/grants/{grant_id}/delegations", status_code=201)
    def delegate(
        grant_id: str, body: DelegationRequest, principal: Principal = Depends(authenticate)
    ):
        target = targets.get(body.target)
        if target is None:
            raise SecurityError("INVALID_DELEGATE")
        args = body.model_dump(exclude={"target", "permissions"})
        return service.delegate(
            principal,
            grant_id,
            target,
            [Permission(**p.model_dump()) for p in body.permissions],
            **args,
        )

    @app.post("/v1/grants/{grant_id}/revoke")
    def revoke(grant_id: str, principal: Principal = Depends(authenticate)):
        return service.revoke_grant(principal, grant_id)

    @app.post("/v1/tasks/{task_id}/actions", status_code=201)
    def propose(task_id: str, body: ActionRequest, principal: Principal = Depends(authenticate)):
        return service.propose(principal, task_id, **body.model_dump())

    @app.get("/v1/actions/{action_id}")
    def action(action_id: str, principal: Principal = Depends(authenticate)):
        return service.get_action(principal, action_id)

    @app.post("/v1/actions/{action_id}/approval")
    def request_approval(action_id: str, principal: Principal = Depends(authenticate)):
        return service.request_approval(principal, action_id)

    @app.post("/v1/approvals/{approval_id}/decision")
    def approve(
        approval_id: str, body: ApprovalRequest, principal: Principal = Depends(authenticate)
    ):
        return service.decide_approval(principal, approval_id, **body.model_dump())

    @app.post("/v1/actions/{action_id}/execute")
    def execute(action_id: str, principal: Principal = Depends(authenticate)):
        return service.execute(principal, action_id)

    @app.get("/v1/actions/{action_id}/execution")
    def execution(action_id: str, principal: Principal = Depends(authenticate)):
        return service.get_execution(principal, action_id)

    return app
