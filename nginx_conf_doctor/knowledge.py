"""Справочные данные о директивах nginx (основные модули из официальной поставки)."""
from __future__ import annotations

from typing import Dict, FrozenSet, Set

_RAW = """
accept_mutex accept_mutex_delay access_log add_after_body add_before_body add_header add_trailer
addition_types aio aio_write alias allow ancient_browser ancient_browser_value auth_basic
auth_basic_user_file auth_delay auth_request auth_request_set autoindex autoindex_exact_size
autoindex_format autoindex_localtime break charset charset_map charset_types chunked_transfer_encoding
client_body_buffer_size client_body_in_file_only client_body_in_single_buffer client_body_temp_path
client_body_timeout client_header_buffer_size client_header_timeout client_max_body_size
connection_pool_size create_full_put_path daemon dav_access dav_methods debug_connection
debug_points default_type deny directio directio_alignment disable_symlinks empty_gif env
error_log error_page etag events expires fastcgi_bind fastcgi_buffer_size fastcgi_buffering
fastcgi_buffers fastcgi_busy_buffers_size fastcgi_cache fastcgi_cache_background_update
fastcgi_cache_bypass fastcgi_cache_key fastcgi_cache_lock fastcgi_cache_lock_age
fastcgi_cache_lock_timeout fastcgi_cache_max_range_offset fastcgi_cache_methods fastcgi_cache_min_uses
fastcgi_cache_path fastcgi_cache_revalidate fastcgi_cache_use_stale fastcgi_cache_valid
fastcgi_catch_stderr fastcgi_connect_timeout fastcgi_force_ranges fastcgi_hide_header
fastcgi_ignore_client_abort fastcgi_ignore_headers fastcgi_index fastcgi_intercept_errors
fastcgi_keep_conn fastcgi_limit_rate fastcgi_max_temp_file_size fastcgi_next_upstream
fastcgi_next_upstream_timeout fastcgi_next_upstream_tries fastcgi_no_cache fastcgi_param
fastcgi_pass fastcgi_pass_header fastcgi_pass_request_body fastcgi_pass_request_headers
fastcgi_read_timeout fastcgi_request_buffering fastcgi_send_lowat fastcgi_send_timeout
fastcgi_socket_keepalive fastcgi_split_path_info fastcgi_store fastcgi_store_access
fastcgi_temp_file_write_size fastcgi_temp_path flv geo geoip_city geoip_country geoip_org
geoip_proxy grpc_buffer_size grpc_connect_timeout grpc_hide_header grpc_next_upstream grpc_pass
grpc_read_timeout grpc_send_timeout grpc_set_header grpc_ssl_certificate grpc_ssl_verify gunzip
gzip gzip_buffers gzip_comp_level gzip_disable gzip_http_version gzip_min_length gzip_proxied
gzip_static gzip_types gzip_vary hash http http2 http2_chunk_size http2_max_concurrent_streams
http2_push http2_push_preload http3 http3_hq http3_max_concurrent_streams http3_stream_buffer_size
if if_modified_since ignore_invalid_headers image_filter imap include index internal ip_hash
keepalive keepalive_disable keepalive_requests keepalive_time keepalive_timeout large_client_header_buffers
least_conn limit_conn limit_conn_dry_run limit_conn_log_level limit_conn_status limit_conn_zone
limit_except limit_rate limit_rate_after limit_req limit_req_dry_run limit_req_log_level
limit_req_status limit_req_zone lingering_close lingering_time lingering_timeout listen load_module
location lock_file log_format log_not_found log_subrequest mail map map_hash_bucket_size
map_hash_max_size master_process max_ranges merge_slashes min_delete_depth mirror
mirror_request_body modern_browser modern_browser_value mp4 mp4_buffer_size mp4_max_buffer_size
msie_padding msie_refresh multi_accept open_file_cache open_file_cache_errors
open_file_cache_min_uses open_file_cache_valid open_log_file_cache output_buffers
override_charset pcre_jit perl perl_modules perl_require perl_set pid port_in_redirect
postpone_output proxy_bind proxy_buffer_size proxy_buffering proxy_buffers proxy_busy_buffers_size
proxy_cache proxy_cache_background_update proxy_cache_bypass proxy_cache_convert_head
proxy_cache_key proxy_cache_lock proxy_cache_lock_age proxy_cache_lock_timeout
proxy_cache_max_range_offset proxy_cache_methods proxy_cache_min_uses proxy_cache_path
proxy_cache_revalidate proxy_cache_use_stale proxy_cache_valid proxy_connect_timeout
proxy_cookie_domain proxy_cookie_flags proxy_cookie_path proxy_force_ranges
proxy_headers_hash_bucket_size proxy_headers_hash_max_size proxy_hide_header proxy_http_version
proxy_ignore_client_abort proxy_ignore_headers proxy_intercept_errors proxy_limit_rate
proxy_max_temp_file_size proxy_method proxy_next_upstream proxy_next_upstream_timeout
proxy_next_upstream_tries proxy_no_cache proxy_pass proxy_pass_header proxy_pass_request_body
proxy_pass_request_headers proxy_protocol proxy_protocol_timeout proxy_read_timeout proxy_redirect
proxy_request_buffering proxy_send_lowat proxy_send_timeout proxy_set_body proxy_set_header
proxy_socket_keepalive proxy_ssl_certificate proxy_ssl_certificate_key proxy_ssl_ciphers
proxy_ssl_name proxy_ssl_protocols proxy_ssl_server_name proxy_ssl_session_reuse
proxy_ssl_trusted_certificate proxy_ssl_verify proxy_ssl_verify_depth proxy_store
proxy_store_access proxy_temp_file_write_size proxy_temp_path quic_retry quic_gso
random random_index read_ahead real_ip_header real_ip_recursive recursive_error_pages
referer_hash_bucket_size referer_hash_max_size request_pool_size reset_timedout_connection
resolver resolver_timeout return rewrite rewrite_log root satisfy scgi_pass scgi_param
secure_link secure_link_md5 secure_link_secret send_lowat send_timeout sendfile sendfile_max_chunk
server server_name server_name_in_redirect server_names_hash_bucket_size server_names_hash_max_size
server_tokens set set_real_ip_from slice smtp_auth split_clients ssi ssi_types ssl
ssl_buffer_size ssl_certificate ssl_certificate_key ssl_ciphers ssl_client_certificate
ssl_conf_command ssl_crl ssl_dhparam ssl_early_data ssl_ecdh_curve ssl_password_file
ssl_prefer_server_ciphers ssl_preread ssl_protocols ssl_reject_handshake ssl_session_cache
ssl_session_ticket_key ssl_session_tickets ssl_session_timeout ssl_stapling ssl_stapling_file
ssl_stapling_responder ssl_stapling_verify ssl_trusted_certificate ssl_verify_client
ssl_verify_depth starttls stream stub_status sub_filter sub_filter_last_modified sub_filter_once
sub_filter_types subrequest_output_buffer_size tcp_nodelay tcp_nopush thread_pool timer_resolution
try_files types types_hash_bucket_size types_hash_max_size underscores_in_headers
uninitialized_variable_warn upstream user userid userid_domain userid_expires userid_name
userid_p3p userid_path userid_service uwsgi_buffering uwsgi_cache uwsgi_param uwsgi_pass
uwsgi_read_timeout valid_referers variables_hash_bucket_size variables_hash_max_size
worker_aio_requests worker_connections worker_cpu_affinity worker_priority worker_processes
worker_rlimit_core worker_rlimit_nofile worker_shutdown_timeout working_directory xml_entities
xslt_stylesheet xslt_types zone server_tokens absolute_redirect status_zone sticky ntlm
health_check proxy_timeout proxy_responses proxy_upload_rate proxy_download_rate preread_buffer_size
preread_timeout ssl_handshake_timeout keyval keyval_zone js_import js_content js_set js_path
auth_jwt auth_jwt_key_file state
"""

KNOWN: FrozenSet[str] = frozenset(_RAW.split())

# Где директива разрешена. Только для наиболее частых ошибок размещения.
CONTEXTS: Dict[str, Set[str]] = {
    "http": {"main"},
    "events": {"main"},
    "stream": {"main"},
    "worker_processes": {"main"},
    "worker_connections": {"events"},
    "user": {"main"},
    "pid": {"main"},
    "server": {"http", "stream", "upstream", "mail"},
    "upstream": {"http", "stream"},
    "map": {"http", "stream"},
    "limit_req_zone": {"http"},
    "limit_conn_zone": {"http", "stream"},
    "log_format": {"http", "stream"},
    "proxy_cache_path": {"http"},
    "location": {"server", "location"},
    "listen": {"server"},
    "server_name": {"server"},
    "ssl_certificate": {"http", "server", "stream", "mail"},
    "ssl_certificate_key": {"http", "server", "stream", "mail"},
    "alias": {"location"},
    "internal": {"location"},
    "limit_except": {"location"},
    "proxy_pass": {"location", "if", "server", "limit_except"},
    "fastcgi_pass": {"location", "if"},
    "keepalive": {"upstream"},
    "least_conn": {"upstream"},
    "ip_hash": {"upstream"},
    "if": {"server", "location"},
}

# Директивы, которые нельзя повторять в одном блоке.
NON_REPEATABLE: FrozenSet[str] = frozenset("""
root alias server_tokens client_max_body_size proxy_pass fastcgi_pass uwsgi_pass grpc_pass
autoindex default_type sendfile tcp_nopush tcp_nodelay keepalive_timeout
gzip gzip_comp_level ssl_protocols ssl_ciphers ssl_prefer_server_ciphers ssl_session_cache
ssl_session_timeout ssl_session_tickets ssl_dhparam ssl_stapling worker_processes worker_connections
proxy_http_version proxy_buffering proxy_read_timeout proxy_connect_timeout proxy_send_timeout
charset try_files expires internal resolver resolver_timeout auth_basic auth_basic_user_file
client_body_timeout client_header_timeout send_timeout merge_slashes
underscores_in_headers server_name_in_redirect absolute_redirect port_in_redirect
""".split())

WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "EXP", "aNULL", "eNULL",
                      "ADH", "AECDH", "PSK", "SRP", "IDEA", "SEED")
DEPRECATED = {
    "ssl": "используйте параметр ssl у директивы listen (директива ssl удалена в 1.25.1)",
    "spdy_headers_comp": "SPDY удалён — используйте HTTP/2",
    "spdy_chunk_size": "SPDY удалён — используйте HTTP/2",
    "http2_push": "HTTP/2 server push удалён в nginx 1.25.1",
    "http2_push_preload": "HTTP/2 server push удалён в nginx 1.25.1",
    "ssl_prefer_server_cipher": "опечатка: ssl_prefer_server_ciphers",
}
SECURITY_HEADERS = {
    "x-content-type-options": "X-Content-Type-Options: nosniff",
    "x-frame-options": "X-Frame-Options (или CSP frame-ancestors)",
    "content-security-policy": "Content-Security-Policy",
    "referrer-policy": "Referrer-Policy",
}
