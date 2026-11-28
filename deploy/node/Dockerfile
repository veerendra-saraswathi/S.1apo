# One image for nodes and the hub: the agent, the hub and the release public
# key, nothing else. A node installs everything it runs from signed bundles.
# Built by `make node-image`, which puts linux binaries and the key here first.
FROM scratch
COPY s1apo-agent /s1apo-agent
COPY s1apo-hub /s1apo-hub
COPY release.pub /etc/s1apo/release.pub
COPY --chown=65532:65532 state/ /var/lib/s1apo/
USER 65532:65532
ENTRYPOINT ["/s1apo-agent"]
