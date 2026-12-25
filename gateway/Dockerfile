FROM owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts

COPY nginx.conf /etc/nginx/templates/conf.d/default.conf.template
COPY modsecurity-custom.conf /etc/modsecurity.d/owasp-crs/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
