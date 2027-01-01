FROM golang:1.26-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /tracker ./examples/external-tracker

FROM scratch
COPY --from=builder /tracker /tracker
EXPOSE 50051
ENTRYPOINT ["/tracker"]
