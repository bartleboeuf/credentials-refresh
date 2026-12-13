FROM public.ecr.aws/docker/library/python:3.15-slim
WORKDIR /app
RUN --mount=type=bind,source=./app-requirements.txt,target=/app/app-requirements.txt pip install --no-cache-dir -r app-requirements.txt
COPY app.py .
EXPOSE 8080
CMD ["python", "app.py"]
