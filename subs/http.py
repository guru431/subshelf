"""Bounded HTTP responses. Never retain a server's error body in diagnostics."""
import httpx


def request(client, method, path, *, limit=16 << 20, **options):
    with client.stream(method, path, **options) as response:
        body = bytearray()
        for block in response.iter_bytes(65536):
            if len(body) + len(block) > limit:
                raise httpx.DecodingError("Слишком большой ответ")
            body.extend(block)
        return httpx.Response(response.status_code, headers=[
            (k, v) for k, v in response.headers.multi_items()
            if k not in {"content-encoding", "content-length", "transfer-encoding"}
        ], content=bytes(body), request=response.request)
