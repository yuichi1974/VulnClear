FROM ghcr.io/zaproxy/zaproxy@sha256:fe2488fefce791fb4cb8588a19b0a3b055f50c66fb6fb729e0f91e3a2c9d88d8
COPY zap_entry.py /proof/
USER 1000:1000
ENTRYPOINT ["python3","/proof/zap_entry.py"]
