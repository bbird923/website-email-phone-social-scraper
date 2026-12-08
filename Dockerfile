# 轻量极速 Python 3.13 slim 镜像（零浏览器依赖，512 MB 内存高并发运行）
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /usr/src/app

# 优先安装依赖以充分利用 Docker 层缓存
COPY requirements.txt ./
RUN pip install --upgrade pip \
    && pip install -r requirements.txt

# 复制源码与 Actor 配置
COPY . ./

# 预编译检查语法完整性
RUN python -m compileall -q src

# Apify Actor 默认启动入口
CMD ["python", "-m", "src"]
