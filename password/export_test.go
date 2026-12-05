package password

import "tensile.tools/auth/internal/emailcode"

// UseParams replaces p's parameters and dummy hash, so tests can hash fast
// with parameters that New refuses.
func UseParams(p *Passwords, params Params) {
	p.params = params
	p.codeParams = emailcode.Params{Memory: 64, Time: 1}
	if err := p.makeDummy(); err != nil {
		panic(err)
	}
}

// LowParams are fast parameters below the OWASP minimum, for tests.
var LowParams = lowParams

// Hashes returns how many Argon2 computations p ran.
func Hashes(p *Passwords) int64 { return p.computed.Load() }

// HashWith hashes password with params, as a stored password would be.
func HashWith(params Params, password string) string {
	h, err := hashPassword(params, normalize(password))
	if err != nil {
		panic(err)
	}
	return h
}

// HoldHashSlots takes n slots of the hashing gate and returns a function
// that frees them.
func HoldHashSlots(p *Passwords, n int) func() {
	for range n {
		p.hashes <- struct{}{}
	}
	return func() {
		for range n {
			<-p.hashes
		}
	}
}
