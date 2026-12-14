FROM node:22-bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pip ffmpeg ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
RUN pip3 install --no-cache-dir --break-system-packages -U "yt-dlp[default]"
WORKDIR /app
COPY package.json server.js netguard.js index.html sitemap.xml robots.txt ads.txt og.b64 *.html ./
ENV PORT=8080
ENV MAX_DURATION_SEC=1800
ENV MAX_FILESIZE_MB=400
ENV LIMIT_PER_HOUR=8
ENV MAX_CONCURRENT=2
EXPOSE 8080
CMD ["node", "server.js"]
