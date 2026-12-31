FROM python:3.14-slim

WORKDIR /app
COPY . /app
RUN python -m pip install --upgrade pip && pip install -e .

EXPOSE 8501
CMD ["streamlit", "run", "app.py", "--server.address", "0.0.0.0", "--server.port", "8501"]
