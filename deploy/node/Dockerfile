# A node: nothing but the agent and the release public key. The agent installs
# everything else from signed bundles. Built by `make node-image`, which puts a
# linux s1apo-agent and the public key here first.
FROM scratch
COPY s1apo-agent /s1apo-agent
COPY release.pub /etc/s1apo/release.pub
COPY --chown=65532:65532 state/ /var/lib/s1apo/
USER 65532:65532
ENTRYPOINT ["/s1apo-agent"]
