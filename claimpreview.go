package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"tensile.tools/auth/internal/token"
)

// ClaimPreview is what a person sees before claiming an agent, from
// [Service.PeekClaim].
type ClaimPreview struct {
	// Agent is the unclaimed agent: its name, the type it reports, whether
	// that type was verified, when it signed up, and its claim deadline.
	Agent Agent
	// Words are four pairing words derived from the claim code. The agent
	// prints the same words with [PairingWords]; the person checks that
	// they match before claiming, so a claim code phished from someone
	// else's terminal shows different words.
	Words [4]string
}

// NeedPeekClaim is the need [Service.PeekClaim] checks.
var NeedPeekClaim = Need{Action: "agent.peek_claim", Assurance: AssuranceRecovering, Human: true}

// ActionPeekClaim is the limiter action for [Service.PeekClaim].
const ActionPeekClaim = "agent.peek_claim"

// PeekClaim shows the unclaimed agent behind a claim code without spending
// the code, so the person can check its name, type, and pairing words
// before granting it scopes with [Service.ClaimAgent]. It is rate-limited
// per person, and every failure returns [ErrClaimInvalid], whether the
// code is malformed, unknown, used, or past its deadline.
func (s *Service) PeekClaim(ctx context.Context, viewer Principal, code string) (ClaimPreview, error) {
	if err := s.Require(ctx, viewer, NeedPeekClaim); err != nil {
		return ClaimPreview{}, err
	}
	if err := s.Runtime().Allow(ctx, ActionPeekClaim, viewer.User); err != nil {
		return ClaimPreview{}, err
	}
	st, ok := s.store.(SignupStore)
	if !ok {
		return ClaimPreview{}, errNoSignupStore
	}
	if kind, err := token.Parse(code, s.brand); err != nil || kind != token.KindClaimCode {
		return ClaimPreview{}, ErrClaimInvalid
	}
	a, err := st.AgentByClaimCode(ctx, token.Hash(code))
	switch {
	case errors.Is(err, ErrNotFound):
		return ClaimPreview{}, ErrClaimInvalid
	case err != nil:
		return ClaimPreview{}, storeErr("peek claim", err)
	case !a.DisabledAt.IsZero() || !a.ClaimBy.After(s.now()):
		return ClaimPreview{}, ErrClaimInvalid
	}
	return ClaimPreview{Agent: a, Words: PairingWords(code)}, nil
}

// PairingWords returns four words derived from a claim code, for an agent
// to print next to its claim link and for [Service.PeekClaim] to show the
// person. Matching words prove the person is claiming the agent in front
// of them. The words carry 32 bits of the code's hash, too few to help
// guess the code.
func PairingWords(code string) [4]string {
	h := sha256.Sum256([]byte("tensile pairing words\x00" + code))
	var out [4]string
	for i := range out {
		out[i] = pairingWords[h[i]]
	}
	return out
}

// MaxCollectWait is the longest [Service.CollectClaimWait] waits.
const MaxCollectWait = 60 * time.Second

// collectPoll is how often CollectClaimWait checks for a claim.
var collectPoll = time.Second

// CollectClaimWait is [Service.CollectClaim] that waits up to wait, at most
// [MaxCollectWait], for a person to claim the agent, so an agent can hold
// one request open instead of polling. It returns as soon as the claim
// happens, when ctx ends, or with [ErrNotClaimed] when wait runs out.
func (s *Service) CollectClaimWait(ctx context.Context, signupToken string, wait time.Duration) (Token, Principal, error) {
	if wait < 0 || wait > MaxCollectWait {
		return Token{}, Principal{}, fmt.Errorf("%w: wait must be 0 to %v", ErrInvalidInput, MaxCollectWait)
	}
	deadline := time.Now().Add(wait)
	for {
		tok, p, err := s.CollectClaim(ctx, signupToken)
		if !errors.Is(err, ErrNotClaimed) || !time.Now().Before(deadline) {
			return tok, p, err
		}
		t := time.NewTimer(min(collectPoll, time.Until(deadline)))
		select {
		case <-ctx.Done():
			t.Stop()
			return Token{}, Principal{}, ctx.Err()
		case <-t.C:
		}
	}
}

// pairingWords has 256 short, distinct words, one for each byte value.
var pairingWords = [256]string{
	"acorn", "alder", "amber", "anchor", "apple", "apricot", "arbor", "arrow", "aspen", "atlas",
	"autumn", "badge", "bagel", "bamboo", "banjo", "barley", "basil", "beacon", "beaver", "birch",
	"biscuit", "bison", "blossom", "bluebell", "bonsai", "breeze", "brook", "bubble", "buckle",
	"cactus", "camel", "candle", "canoe", "canyon", "caramel", "cargo", "carrot", "cedar", "cello",
	"chalk", "cherry", "chestnut", "cider", "cinder", "citrus", "clover", "cobalt", "cocoa", "comet",
	"compass", "copper", "coral", "cotton", "cougar", "crane", "cricket", "crystal", "cypress",
	"daisy", "dawn", "delta", "denim", "dingo", "dolphin", "domino", "dragon", "drum", "dune",
	"eagle", "easel", "echo", "ember", "emerald", "falcon", "feather", "fennel", "fern", "ferry",
	"fig", "finch", "fjord", "flint", "fossil", "fox", "galaxy", "garnet", "gecko", "geyser",
	"ginger", "glacier", "globe", "gnome", "goose", "granite", "grape", "gravel", "guitar", "gull",
	"harbor", "harp", "hazel", "hedge", "heron", "hickory", "honey", "horizon", "husky", "iris",
	"island", "ivory", "jade", "jasmine", "jelly", "juniper", "kayak", "kelp", "kettle", "kiwi",
	"koala", "lagoon", "lantern", "larch", "lemon", "lilac", "lime", "linen", "lizard", "llama",
	"lotus", "lumen", "lynx", "magnet", "mango", "maple", "marble", "meadow", "melon", "mint",
	"mirror", "moose", "mosaic", "moss", "nectar", "nickel", "nutmeg", "oak", "oasis", "ocean",
	"olive", "onyx", "opal", "orbit", "orchid", "otter", "owl", "panda", "papaya", "parrot", "pebble",
	"pecan", "pelican", "pepper", "piano", "pigeon", "pine", "pixel", "plum", "polar", "pond",
	"poppy", "prairie", "prism", "puffin", "pumpkin", "quartz", "quill", "quokka", "rabbit", "radish",
	"raven", "reef", "ribbon", "ridge", "river", "robin", "rocket", "rose", "ruby", "saffron", "sage",
	"salmon", "sapphire", "satin", "sequoia", "shadow", "shell", "sierra", "silver", "sketch", "sky",
	"sparrow", "spruce", "squid", "star", "stone", "storm", "sugar", "summit", "sunset", "swan",
	"tango", "thistle", "thunder", "tiger", "timber", "toast", "topaz", "trout", "tulip", "tundra",
	"turtle", "umber", "valley", "velvet", "violet", "volcano", "walnut", "walrus", "wave", "willow",
	"wind", "winter", "wren", "yarrow", "yeti", "zebra", "zephyr", "zinc", "canary", "meteor",
	"puzzle", "saddle", "tower", "lemur", "badger", "bramble", "cobble", "doodle", "ermine", "fiddle",
	"goblet", "hammock", "igloo", "jigsaw", "kernel", "ladder",
}
