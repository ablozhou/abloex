"""Bound actual ASGI request bytes, including requests without Content-Length."""

from starlette.responses import JSONResponse


class RequestBodyLimit:
    def __init__(self, app, max_bytes=1_048_576):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def reject(code, status):
            response = JSONResponse(
                {"error": code}, status_code=status, headers={"Cache-Control": "no-store"}
            )
            await response(scope, receive, send)

        lengths = [value for key, value in scope.get("headers", ()) if key == b"content-length"]
        if len(lengths) > 1 or any(not value.isdigit() for value in lengths):
            await reject("INVALID_CONTENT_LENGTH", 400)
            return
        if lengths and (len(lengths[0]) > 10 or int(lengths[0]) > self.max_bytes):
            await reject("PAYLOAD_TOO_LARGE", 413)
            return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.max_bytes:
                await reject("PAYLOAD_TOO_LARGE", 413)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        consumed = False

        async def bounded_receive():
            nonlocal consumed
            if not consumed:
                consumed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, bounded_receive, send)
