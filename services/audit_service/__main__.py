from common.web import serve

if __name__ == "__main__":
    serve("services.audit_service.app:app", 8082)
