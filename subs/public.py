"""Read-only subscription endpoint for a private socket behind an HTTPS proxy."""
import re

from fastapi import FastAPI, Request
from fastapi.responses import Response

from .publish import NB_SUFFIX, TOKEN_RE, ascii_header, managed_tokens


def create_publisher(directory):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)

    @app.api_route("/{token}", methods=["GET", "HEAD"])
    def subscription(request: Request, token: str):
        missing = Response(status_code=404, headers={"Cache-Control": "no-store"})
        if not TOKEN_RE.fullmatch(token):
            return missing
        try:
            path = directory / ".htaccess"
            if path.is_symlink() or token not in managed_tokens(directory):
                return missing
            rules = path.read_text(encoding="utf-8")
            block = rules.partition(f'<FilesMatch "^{token}(\\{NB_SUFFIX})?$">')[2].partition("</FilesMatch>")[0]
            ua = re.search(r"RewriteCond %\{HTTP_USER_AGENT\} ([\w|-]+) \[NC\]", rules)
            if not block or not ua:
                return missing
            suffix = NB_SUFFIX if re.search(ua[1], request.headers.get("user-agent", ""), re.I) else ""
            file = directory / (token + suffix)
            if not file.is_file() or file.is_symlink():
                return missing
            body = file.read_bytes()
            headers = {k: ascii_header(k, v.replace("%%", "%")) for k, v in re.findall(
                r'Header set (profile-title|profile-update-interval|support-url|subscription-userinfo|announce) "([^"\r\n]*)"', block)}
            if not headers.get("profile-title") or not body:
                return missing
            headers.update({"Cache-Control": "no-store", "Vary": "User-Agent", "X-Robots-Tag": "noindex",
                            "X-Content-Type-Options": "nosniff", "Content-Length": str(len(body))})
        except (OSError, ValueError, re.error):
            return missing
        return Response(body if request.method == "GET" else b"", headers=headers, media_type="text/plain")

    return app
