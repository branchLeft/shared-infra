#!/bin/sh
# Test stand-in for docker, installed by prepare.yml. It is not a Docker and proves nothing about
# the real one: it answers the commands the role and the shared Compose unit make. The real
# iptables rules are the Molecule scenario's; the spool itself is not run.
echo "docker $*" >> /var/log/docker-standin.calls
state=/var/lib/standin-docker
case $1 in
  volume)
    case $2 in
      inspect)
        [ -d "/var/lib/docker/volumes/$3/_data" ] || { echo "Error: No such volume: $3" >&2; exit 1; }
        printf '[{"Name": "%s", "Mountpoint": "/var/lib/docker/volumes/%s/_data"}]\n' "$3" "$3"
        ;;
      create)
        mkdir -p "/var/lib/docker/volumes/$3/_data"
        echo "$3"
        ;;
      *) exit 1 ;;
    esac
    ;;
  inspect)
    case $2 in
      --format)
        case $(cat "$state/running") in
          no-answer) echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock." >&2; exit 1 ;;
          absent) echo "Error: No such object: $4" >&2; exit 1 ;;
          *) cat "$state/running" ;;
        esac
        ;;
      *) cat "$state/inspect.json" ;;
    esac
    ;;
  port) cat "$state/port.txt" ;;
  stop) echo false > "$state/running" ;;
  exec)
    # The spool's register: with no name the probe answers exit 2, as the form that knows --key-stdin
    # does; with a sender domain, register answers as the spool does, and never prints a key.
    case " $* " in
      *" --sender-domain "*) echo "Registered stand-in.sites.publicpress.co.uk (sender: any local part at stand-in.sites.publicpress.co.uk)."; exit 0 ;;
      *) echo "Usage: register <credential-domain> --sender-domain <domain> --key-stdin" >&2; exit 2 ;;
    esac
    ;;
  compose)
    case $2 in
      up) echo true > "$state/running" ;;
      stop) echo false > "$state/running" ;;
    esac
    exit 0
    ;;
  *) exit 1 ;;
esac
