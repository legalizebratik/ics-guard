import uvicorn

from common.config import env, env_int


def serve(app_path: str, default_port: int) -> None:
    uvicorn.run(
        app_path,
        host=env("LISTEN_HOST", "0.0.0.0"),
        port=env_int("LISTEN_PORT", default_port),
        ssl_certfile=env("TLS_CERT_FILE"),
        ssl_keyfile=env("TLS_KEY_FILE"),
        log_level=env("LOG_LEVEL", "info").lower(),
    )
