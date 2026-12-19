package proxyhub

import (
	"context"
	"sync"
)

// RunPool applies work to each item with at most n workers running at once. It
// returns when every item has been processed or ctx is cancelled. This is the
// bounded pool the validator uses instead of spawning one goroutine per proxy.
func RunPool[T any](ctx context.Context, n int, items []T, work func(context.Context, T)) {
	if n < 1 {
		n = 1
	}
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(item T) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			work(ctx, item)
		}(it)
	}
	wg.Wait()
}
