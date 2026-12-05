package memstore_test

import (
	"testing"

	auth "tensile.tools/auth"
	"tensile.tools/auth/memstore"
	"tensile.tools/auth/storetest"
)

func TestConformance(t *testing.T) {
	t.Parallel()
	storetest.Run(t, func(*testing.T) auth.Store { return memstore.New() })
}

func TestFactorConformance(t *testing.T) {
	t.Parallel()
	storetest.RunFactors(t, func(*testing.T) storetest.FullStore { return memstore.New() })
}

func TestSignupConformance(t *testing.T) {
	t.Parallel()
	storetest.RunSignup(t, func(*testing.T) storetest.SignupStore { return memstore.New() })
	storetest.RunSignupSettings(t, func(*testing.T) auth.Store { return memstore.New() })
}

func TestDeviceConformance(t *testing.T) {
	t.Parallel()
	storetest.RunDevices(t, func(*testing.T) storetest.DeviceStore { return memstore.New() })
}

func TestIdentityConformance(t *testing.T) {
	t.Parallel()
	storetest.RunIdentities(t, func(*testing.T) storetest.IdentityStore { return memstore.New() })
}

func TestEmailConformance(t *testing.T) {
	t.Parallel()
	storetest.RunEmails(t, func(*testing.T) storetest.EmailStore { return memstore.New() })
}

func TestTransferConformance(t *testing.T) {
	t.Parallel()
	storetest.RunTransfer(t, func(*testing.T) storetest.TransferStore { return memstore.New() })
}
