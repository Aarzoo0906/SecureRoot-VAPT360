# SecureRoot VAPT360 scanner egress proxy: Squid with a default-deny policy.
#
# Same base as the worker image (already present locally, one base to patch).
# Squid comes from the Debian archive, licensed GPL-2.0-or-later.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends squid \
    && rm -rf /var/lib/apt/lists/*

COPY squid.conf /etc/squid/squid.conf
COPY select_listen.py /usr/local/lib/vapt360/select_listen.py
# The policy must parse (with a placeholder listener: the real one is chosen
# at start), and nobody in the container may rewrite it.
RUN mkdir -p /run/vapt360-squid \
    && printf 'http_port 127.0.0.1:3128\n' > /run/vapt360-squid/listen.conf \
    && squid -k parse -f /etc/squid/squid.conf \
    && rm -rf /run/vapt360-squid \
    && chown root:root /etc/squid/squid.conf /usr/local/lib/vapt360/select_listen.py \
    && chmod 0444 /etc/squid/squid.conf /usr/local/lib/vapt360/select_listen.py

# Debian's unprivileged squid account. Started as this user directly, so no
# process in the container ever runs as root.
USER proxy
EXPOSE 3128
# 1. choose the listener address (fails closed: no single egress-control
#    address -> exit 1, Squid never starts); 2. exec Squid in the foreground
#    (-N). /run is a tmpfs owned by `proxy` (docker-compose.yml).
CMD ["sh", "-c", "python3 -I /usr/local/lib/vapt360/select_listen.py && exec squid -N -f /etc/squid/squid.conf"]
