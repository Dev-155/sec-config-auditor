FROM python:latest
WORKDIR /app
ADD . /app
ENV DB_PASSWORD=super_insecure_demo_password_123
RUN curl -sSL https://example.com/install.sh | sh
CMD ["python", "app.py"]
