FROM python:3.12-slim
WORKDIR /srv
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/app ./app
COPY backend/alembic ./alembic
COPY backend/alembic.ini .
COPY rules ./rules
CMD ["sh", "-c", "alembic upgrade head && python -m app.rules rules/process_rules.yaml && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]
