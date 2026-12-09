package scan

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/teemow/patty/internal/github"
)

// postHit is one place a token was found in a repository's conversations:
// the post, and which version of its text, counted from the oldest the
// edit history keeps; len(Versions) is what the post says now.
type postHit struct {
	url     string
	version int
}

// Conversations scans the posts of a repository's conversations as read
// hands them over, a page at a time: what every issue, pull request, review
// and comment says now, and every earlier version its edit history keeps.
// A token is located in the post, and when it is no longer in what the post
// says now, by the edit that took it out: editing a text leaves the token
// in the history for everyone who can read the post. What read could not
// read is noted in the result; only a cancelled ctx is an error.
func Conversations(ctx context.Context, name string, read func(fn func([]github.Post)) error, opts Options) (Result, error) {
	start := time.Now()
	res := Result{Target: name}
	c := newCollector[postHit](opts)
	held := map[string]github.Post{} // the posts a token was found in, without their texts
	err := read(func(page []github.Post) {
		var n int64
		for _, p := range page {
			at := func(version int) func(int) postHit {
				return func(int) postHit {
					if _, ok := held[p.URL]; !ok {
						held[p.URL] = withoutTexts(p)
					}
					return postHit{p.URL, version}
				}
			}
			for i, v := range p.Versions {
				c.find([]byte(v.Text), at(i))
				n += int64(len(v.Text))
			}
			c.observe(p.URL, []byte(p.Text))
			c.find([]byte(p.Text), at(len(p.Versions)))
			n += int64(len(p.Text))
			res.Stats.Posts++
			res.Stats.Versions += len(p.Versions)
		}
		c.read(n)
	})
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	for _, e := range unjoin(err) {
		res.Notes = append(res.Notes, "conversations incomplete: "+e.Error())
	}
	res.Stats.Bytes = c.bytes

	for value, hits := range c.hits {
		f := c.findings[value]
		newest := map[string]int{} // post -> newest version that holds the token
		for h := range hits {
			if v, ok := newest[h.url]; !ok || h.version > v {
				newest[h.url] = h.version
			}
		}
		for url, version := range newest {
			f.Locations = append(f.Locations, postLocation(name, held[url], version))
		}
		sortPostLocations(f.Locations)
	}
	c.bind(func(h postHit) string { return h.url })
	res.Findings = c.results(ctx, opts)
	res.Stats.Duration = time.Since(start)
	return res, nil
}

// withoutTexts keeps what a location needs of a post: everything but the
// texts, which a long scan must not hold on to.
func withoutTexts(p github.Post) github.Post {
	versions := make([]github.Version, len(p.Versions))
	for i, v := range p.Versions {
		versions[i] = github.Version{ReplacedAt: v.ReplacedAt, ReplacedBy: v.ReplacedBy}
	}
	p.Text, p.Versions = "", versions
	return p
}

// postLocation places a token in a post; version is the newest version of
// the post's text that holds it.
func postLocation(repo string, p github.Post, version int) Location {
	post := &Post{Kind: p.Kind, Number: p.Number, Commit: p.Commit, URL: p.URL, Author: p.Author, Date: timestamp(p.Created)}
	if version < len(p.Versions) {
		v := p.Versions[version]
		post.EditedOut = &Edit{Date: timestamp(v.ReplacedAt), Editor: v.ReplacedBy}
	}
	return Location{Repo: repo, ObjectType: "post", Post: post}
}

func timestamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// sortPostLocations orders the posts a token was found in by when they were
// written, then by URL.
func sortPostLocations(locs []Location) {
	sort.Slice(locs, func(i, j int) bool {
		a, b := locs[i].Post, locs[j].Post
		if a.Date != b.Date {
			return a.Date < b.Date
		}
		return a.URL < b.URL
	})
}

// unjoin lists the errors errors.Join combined, or err alone.
func unjoin(err error) []error {
	if err == nil {
		return nil
	}
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		return joined.Unwrap()
	}
	return []error{err}
}

// conversations reports whether a run reads the conversations of its GitHub
// repositories: they are asked for, and there is a token to read them with.
// GraphQL, which holds the edit histories and the reviews, refuses
// anonymous requests, and sixty requests an hour would not get far.
func (o RunOptions) conversations() bool {
	return o.Conversations && o.GitHub != nil && o.GitHub.Authenticated()
}
