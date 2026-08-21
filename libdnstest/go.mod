module github.com/libdns/njalla/libdnstest

go 1.23

require (
	github.com/libdns/libdns v1.1.0
	github.com/libdns/njalla v0.0.0
)

replace (
	github.com/libdns/libdns => github.com/libdns/libdns v1.2.0-alpha.1.0.20250913035451-da352cac42d0
	github.com/libdns/njalla => ../
)
