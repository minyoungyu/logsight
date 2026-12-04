# 공개 데모 이미지. 실행 시 LOGSIGHT_DEMO=1 로 고정되어 업로드·API 문서·AI 호출이 꺼진다.
# 취약 테스트 사이트(lab/)와 테스트 코드는 .dockerignore 로 이미지에서 뺀다.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LOGSIGHT_DEMO=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py ./
COPY logsight ./logsight
COPY samples ./samples

RUN useradd --create-home --uid 10001 app
USER app

EXPOSE 8000
# App Runner/ECS 등은 PORT 환경변수를 줄 수 있다. 없으면 8000.
# 로드밸런서(ALB) 뒤에서 로그인 웹서비스(LOGSIGHT_DB)로 띄우면 FORWARDED_ALLOW_IPS=<ALB가 있는 서브넷 등>을 함께 준다.
# 주지 않으면 uvicorn은 127.0.0.1의 X-Forwarded-*만 믿어서 모든 사용자가 ALB IP 하나로 보이고(로그인 잠금이 함께 걸림), Secure 쿠키·HSTS가 붙지 않는다.
CMD ["sh", "-c", "exec uvicorn app:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers"]
