# SecureRoot VAPT360 scanner egress proxy: Squid with a default-deny policy.
#
# Same base as the worker image (already present locally, one base to patch).
# Squid comes from the Debian archive, licensed GPL-2.0-or-later.
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends squid \
    && rm -rf /var/lib/apt/lists/*

COPY squid.conf /etc/squid/squid.conf
# The policy must parse, and nobody in the container may rewrite it.
RUN squid -k parse -f /etc/squid/squid.conf \
    && chown root:root /etc/squid/squid.conf && chmod 0444 /etc/squid/squid.conf

# Debian's unprivileged squid account. Started as this user directly, so no
# process in the container ever runs as root.
USER proxy
EXPOSE 3128
# -N: stay in the foreground, no daemon/child supervisor.
CMD ["squid", "-N", "-f", "/etc/squid/squid.conf"]
