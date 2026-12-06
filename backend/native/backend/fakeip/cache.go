package fakeip

import (
	"container/list"
	"sync"
	"time"
)

type cacheKey struct {
	name, upstream string
	qtype          uint16
	network        uint64
}

type cacheValue struct {
	key     cacheKey
	records records
	expires time.Time
}

type dnsCache struct {
	mu    sync.Mutex
	order list.List
	items map[cacheKey]*list.Element
}

func (c *dnsCache) get(key cacheKey, now time.Time) (records, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem := c.items[key]; elem != nil {
		item := elem.Value.(cacheValue)
		if now.Before(item.expires) {
			c.order.MoveToFront(elem)
			result := item.records
			result.ttl = uint32(item.expires.Sub(now) / time.Second)
			return result, true
		}
		c.order.Remove(elem)
		delete(c.items, key)
	}
	return records{}, false
}

func (c *dnsCache) put(key cacheKey, value records, limit int, started time.Time) {
	if value.ttl == 0 || limit == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	item := cacheValue{key, value, started.Add(time.Duration(value.ttl) * time.Second)}
	if elem := c.items[key]; elem != nil {
		elem.Value = item
		c.order.MoveToFront(elem)
		return
	}
	if len(c.items) == limit {
		last := c.order.Back()
		delete(c.items, last.Value.(cacheValue).key)
		c.order.Remove(last)
	}
	c.items[key] = c.order.PushFront(item)
}

func (c *dnsCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.items)
	c.order.Init()
}
