# Alpine builder image pin for build-alpine-iso.sh (Audit D18).
#
# This Dockerfile exists so Dependabot's docker ecosystem tracks and
# updates the builder pin: build-alpine-iso.sh reads the FROM reference
# below and runs it directly (the ISO build tools are apk-added inside
# the container at runtime), so nothing is ever built from this file.
# Keep the tag + digest pin. A builder minor bump also needs
# ALPINE_ISO_VERSION and the base-ISO SHA-256 pins in
# build-alpine-iso.sh updated by hand.
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
