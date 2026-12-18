module github.com/axonwall/axonwall/apps/axonwall-console

go 1.26.0

require (
	// Audit D20: github.com/skip2/go-qrcode (v0.0.0-20200617195104, no
	// releases since 2020) replaced with github.com/mdp/qrterminal/v3
	// (maintained; v3.2.1), which renders the same management-URL QR
	// code in the console. Only one call site used the old library
	// (main.go actionDisplayQRCode: New + ToSmallString), now
	// qrterminal.GenerateHalfBlock(..., qrterminal.M, os.Stdout).
	github.com/mdp/qrterminal/v3 v3.2.1
	golang.org/x/crypto v0.61.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/term v0.49.0 // indirect
	rsc.io/qr v0.2.0 // indirect
)
