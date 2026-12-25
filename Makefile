.PHONY: test build up down logs

test:
	go test -race ./...

build:
	podman build -t wa-kiosk containers/kiosk
	podman build -t wa-gateway -f containers/gateway/Containerfile .

up: build
	./deploy/dev-up.sh

down:
	podman pod rm -f wa-poc

logs:
	podman logs -f wa-gateway
