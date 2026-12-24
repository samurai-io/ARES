FROM golang:1.26-alpine AS build
WORKDIR /src
COPY server/go.mod server/*.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/console .

FROM scratch
COPY --from=build /out/console /console
COPY --from=build /usr/local/go/LICENSE /licenses/Go.txt
COPY --chown=65532:65532 static /static
USER 65532:65532
ENTRYPOINT ["/console"]
CMD ["-listen", ":8797", "-workspace", "http://workspace:8797", "-assets", "/static", "-model", "http://model:11434"]
