"""Демо-конфиги интернет-магазина: «до» (с типичными ошибками) и «после» (исправленный)."""
from __future__ import annotations

import os
from typing import Dict, List

BEFORE: Dict[str, str] = {
    "nginx.conf": """\
user www-data;
worker_processes 2;
pid /run/nginx.pid;

events {
    worker_connections 512;
}

http {
    include mime.types;
    default_type application/octet-stream;
    sendfile on;
    server_token off;

    log_format main '$remote_addr - $remote_user [$time_local] "$request" $status';
    access_log /var/log/nginx/access.log mian;

    limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;

    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers ALL:!aNULL:RC4-SHA;

    upstream shop_app {
        server 127.0.0.1:8000;
        keepalive 16;
    }

    include conf.d/*.conf;
}
""",
    "conf.d/shop.conf": """\
# Интернет-магазин: HTTP и HTTPS
server {
    listen 80;
    server_name shop.example.com;
    root /var/www/shop;

    location / {
        try_files $uri $uri/ /index.html;
    }
}

server {
    listen 443 ssl http2;
    server_name shop.example.com;
    root /var/www/shop;

    ssl_certificate     /etc/ssl/shop.crt;
    ssl_certificate_key /etc/ssl/shop.key;

    client_max_body_size 0;
    add_header Strict-Transport-Security "max-age=3600";
    add_header X-Content-Type-Options nosniff;

    location / {
        try_files $uri $uri/ /index.html;
    }

    location /static {
        alias /var/www/shop/static/;
        autoindex on;
    }

    location /api/ {
        add_header Cache-Control no-store;
        proxy_pass http://shop_app;
        proxy_set_header Host $http_host;
    }

    location ~ ^/v2/ {
        proxy_pass http://shop_app/api/;
    }

    location /login {
        limit_req zone=signin burst=5;
        proxy_pass http://shop_ap;
    }

    location ~ \\.php {
        fastcgi_pass unix:/run/php/php-fpm.sock;
        include fastcgi_params;
    }

    location /fetch {
        proxy_pass http://$arg_url;
    }

    location /nginx_status {
        stub_status;
    }

    location /admin {
        allow all;
        deny 203.0.113.0/24;
        if ($http_x_debug) {
            add_header X-Debug on;
        }
    }

    location /legacy {
        rewrite ^(.*)$ https://old.example.com$1 permanent;
    }
}
""",
    "conf.d/blog.conf": """\
server {
    listen 80;
    server_name blog.example.com;

    location / {
        proxy_pass http://127.0.0.1:2368;
    }
}
""",
}

AFTER: Dict[str, str] = {
    "nginx.conf": """\
user www-data;
worker_processes auto;
pid /run/nginx.pid;

events {
    worker_connections 2048;
}

http {
    include mime.types;
    default_type application/octet-stream;
    sendfile on;
    server_tokens off;

    gzip on;
    gzip_types text/css application/javascript application/json image/svg+xml;

    log_format main '$remote_addr - $remote_user [$time_local] "$request" $status';
    access_log /var/log/nginx/access.log main;

    limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;

    upstream shop_app {
        server 127.0.0.1:8000;
        keepalive 16;
    }

    upstream blog_app {
        server 127.0.0.1:2368;
        keepalive 8;
    }

    # Запросы с неизвестным Host и по IP — закрываем соединение
    server {
        listen 80 default_server;
        listen 443 ssl default_server;
        server_name _;
        ssl_reject_handshake on;
        return 444;
    }

    include conf.d/*.conf;
}
""",
    "conf.d/shop.conf": """\
# Интернет-магазин: HTTP → HTTPS
server {
    listen 80;
    server_name shop.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name shop.example.com;
    root /var/www/shop;

    ssl_certificate     /etc/ssl/shop.crt;
    ssl_certificate_key /etc/ssl/shop.key;

    client_max_body_size 20m;
    include snippets/security-headers.conf;

    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;

    location / {
        try_files $uri $uri/ /index.html;
    }

    location ~ /\\.(?!well-known) {
        deny all;
    }

    location /static/ {
        alias /var/www/shop/static/;
    }

    location /api/ {
        include snippets/security-headers.conf;
        add_header Cache-Control no-store always;
        proxy_pass http://shop_app;
    }

    location ~ ^/v2/(.*)$ {
        proxy_pass http://shop_app;
    }

    location = /login {
        limit_req zone=login burst=5;
        proxy_pass http://shop_app;
    }

    location ~ \\.php$ {
        try_files $uri =404;
        fastcgi_pass unix:/run/php/php-fpm.sock;
        include fastcgi_params;
    }

    location = /nginx_status {
        stub_status;
        allow 127.0.0.1;
        deny all;
    }

    location /admin/ {
        deny 203.0.113.0/24;
        allow 10.0.0.0/8;
        deny all;
        proxy_pass http://shop_app;
    }

    location /legacy/ {
        return 301 https://old.example.com$request_uri;
    }
}
""",
    "conf.d/blog.conf": """\
server {
    listen 80;
    server_name blog.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name blog.example.com;

    ssl_certificate     /etc/ssl/blog.crt;
    ssl_certificate_key /etc/ssl/blog.key;
    include snippets/security-headers.conf;

    location / {
        proxy_pass http://blog_app;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
""",
    "snippets/security-headers.conf": """\
# Общие защитные заголовки — подключаются через include в каждом блоке с add_header
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options nosniff always;
add_header X-Frame-Options DENY always;
add_header Referrer-Policy strict-origin-when-cross-origin always;
""",
}


def write_demo(target: str) -> List[str]:
    """Записывает before/ и after/ в target. Возвращает список созданных файлов."""
    created: List[str] = []
    for variant, files in (("before", BEFORE), ("after", AFTER)):
        for rel, text in files.items():
            path = os.path.join(target, variant, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            created.append(path)
    return created
