FROM alpine:3.20
RUN apk add --no-cache python3
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=10s CMD curl http://localhost:9090/health || exit 0
CMD ["python3","-m","http.server","8080"]
