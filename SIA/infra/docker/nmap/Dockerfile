FROM kalilinux/kali-rolling

RUN apt-get update && \
    apt-get install -y --no-install-recommends nmap ncat && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /scans
ENTRYPOINT ["nmap"]
