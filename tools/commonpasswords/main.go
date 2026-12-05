// Command commonpasswords regenerates password/common.txt and
// password/common.LICENSE from SecLists' list of the 100,000 most common
// passwords in Mark Burnett's 10 million passwords.
//
// It resolves the newest commit of the SecLists repository, downloads the
// list and the license at that commit, keeps the first 10,000 entries of
// at least 8 characters, lowercased and without duplicates, in order of
// frequency, and writes both files. From the repository root, run:
//
//	cd tools && go run ./commonpasswords -out ../password
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	repo     = "danielmiessler/SecLists"
	listPath = "Passwords/Common-Credentials/xato-net-10-million-passwords-100000.txt"
	// keep is how many entries the embedded list holds.
	keep = 10_000
	// minLen is the shortest entry kept, in characters: shorter passwords
	// can never pass the policy's minimum length.
	minLen = 8
	// maxBody bounds each download.
	maxBody = 8 << 20
)

var sha = regexp.MustCompile(`^[0-9a-f]{40}$`)

func main() {
	out := flag.String("out", "../password", "the directory to write common.txt and common.LICENSE to")
	commit := flag.String("commit", "", "the SecLists commit to use; default: the newest on master")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := run(ctx, *out, *commit); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, out, commit string) error {
	if commit == "" {
		var err error
		if commit, err = newestCommit(ctx); err != nil {
			return err
		}
	}
	if !sha.MatchString(commit) {
		return fmt.Errorf("commonpasswords: %q isn't a commit hash", commit)
	}
	raw := "https://raw.githubusercontent.com/" + repo + "/" + commit + "/"
	list, err := get(ctx, raw+listPath)
	if err != nil {
		return err
	}
	license, err := get(ctx, raw+"LICENSE")
	if err != nil {
		return err
	}
	entries, err := filter(strings.NewReader(string(list)))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "common.txt"), []byte(strings.Join(entries, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	notice := fmt.Sprintf(`password/common.txt holds the first %d entries of at least %d characters,
lowercased and without duplicates, of

  %s

in the SecLists repository (https://github.com/%s), at commit

  %s

tools/commonpasswords regenerates it.

The passwords come from the 10 million passwords that Mark Burnett
released to the public domain in 2015. SecLists distributes the list
under the following license.

%s`, keep, minLen, listPath, repo, commit, strings.TrimSpace(string(license))+"\n")
	if err := os.WriteFile(filepath.Join(out, "common.LICENSE"), []byte(notice), 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %d entries from %s@%s\n", len(entries), repo, commit)
	return nil
}

// filter keeps the first keep entries of at least minLen characters,
// lowercased and without duplicates, in order.
func filter(r io.Reader) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() && len(out) < keep {
		line := strings.ToLower(strings.TrimRight(sc.Text(), "\r"))
		if !utf8.ValidString(line) || utf8.RuneCountInString(line) < minLen || seen[line] || strings.ContainsAny(line, "\n\x00") {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) < keep {
		return nil, fmt.Errorf("commonpasswords: only %d entries qualify, want %d", len(out), keep)
	}
	return out, nil
}

func newestCommit(ctx context.Context) (string, error) {
	body, err := get(ctx, "https://api.github.com/repos/"+repo+"/commits/master")
	if err != nil {
		return "", err
	}
	var c struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(body, &c); err != nil {
		return "", fmt.Errorf("commonpasswords: reading the commit: %w", err)
	}
	return c.SHA, nil
}

func get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "commonpasswords")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("commonpasswords: GET %s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, errors.New("commonpasswords: " + url + " is larger than 8 MiB")
	}
	return body, nil
}
