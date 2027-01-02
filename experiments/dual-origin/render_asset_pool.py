#!/usr/bin/env python3
"""Offline rendering only. Never read or edit live Nginx configs; stdout only."""
import argparse
from pathlib import Path
import sys


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("Reviewed Nginx anchor missing or ambiguous: " + old[:80])
    return text.replace(old, new)


def max_conf(text):
    return replace_once(text, "location / { try_files $uri $uri/ =404; }",
        '''# Preserve current release and fall back only to verified pooled assets.
location ^~ /assets/ { try_files $uri @dual_origin_max_asset; }
location @dual_origin_max_asset {
    root /var/www/maxzolotoy/.dual-origin-assets;
    try_files $uri =404;
}
location / { try_files $uri $uri/ =404; }''')


def front_conf(text):
    anchor = "# Only fingerprinted public JS/CSS uses negotiated compression."
    return replace_once(text, anchor, '''# Confine the extra static roots to internal/njs-selected asset locations.
location @zd_pooled_asset {
    root /var/www/zolotoy-dev-production/.dual-origin-assets;
    js_header_filter zd.headers;
    max_ranges 0;
    try_files $zd_file =404;
    error_page 404 = @zd_asset_error;
}
location @zd_pooled_compressed_asset {
    root /var/www/zolotoy-dev-production/.dual-origin-assets;
    js_header_filter zd.headers;
    max_ranges 0;
    gzip on;
    gzip_types text/css application/javascript text/javascript;
    gzip_min_length 1024;
    gzip_comp_level 3;
    gzip_vary off;
    try_files $zd_file =404;
    error_page 404 = @zd_asset_error;
}

''' + anchor)


def front_js(text):
    text = replace_once(text, "    if (!actual.endsWith('/') && file(root, actual)) {\n        r.variables.zd_file = actual;",
        r'''    const pooled = /^\/assets\/[A-Za-z0-9_][A-Za-z0-9._-]{0,198}$/.test(actual)
        && !file(root, actual)
        && file('/var/www/zolotoy-dev-production/.dual-origin-assets', actual);
    if (!actual.endsWith('/') && (file(root, actual) || pooled)) {
        r.variables.zd_file = actual;''')
    text = replace_once(text, "r.internalRedirect('@zd_compressed_asset');",
        "r.internalRedirect(pooled ? '@zd_pooled_compressed_asset' : '@zd_compressed_asset');")
    return replace_once(text, "r.internalRedirect(actual === '/sitemap.xml' ? '@zd_sitemap' : '@zd_static');",
        "r.internalRedirect(actual === '/sitemap.xml' ? '@zd_sitemap' : (pooled ? '@zd_pooled_asset' : '@zd_static'));")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transform", choices=["max-conf", "front-conf", "front-js"])
    parser.add_argument("reviewed_copy", type=Path)
    args = parser.parse_args()
    path = args.reviewed_copy
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 128*1024:
        raise ValueError("Only small reviewed regular files are accepted")
    text = path.read_text()
    if "dual-origin-assets" in text or "dual_origin_max_asset" in text:
        raise ValueError("Already adapted; review rather than rewriting")
    fn = {"max-conf":max_conf,"front-conf":front_conf,"front-js":front_js}[args.transform]
    sys.stdout.write(fn(text))

if __name__ == "__main__":
    main()
