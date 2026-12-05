package sqlitestore

// SetMidSwapHook sets the hook that runs in the middle of SwapToken. Tests
// only.
func SetMidSwapHook(f func()) { testHookMidSwap = f }
