FROM gcr.io/distroless/static
COPY app /app
EXPOSE 3000
CMD ["/app"]
