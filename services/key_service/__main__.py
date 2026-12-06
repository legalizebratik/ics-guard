from common.web import serve

if __name__ == "__main__":
    serve("services.key_service.app:app", 8081)
