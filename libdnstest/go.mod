module github.com/dweee/libdns-njalla/libdnstest

go 1.23

require (
	github.com/dweee/libdns-njalla v0.0.0
	github.com/libdns/libdns v1.1.0
)

replace (
	github.com/dweee/libdns-njalla => ../
	github.com/libdns/libdns => github.com/libdns/libdns v1.2.0-alpha.1.0.20250913035451-da352cac42d0
)
