package policy

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
)

var sections = map[string]string{
	"security_level": "Tingkat keamanan", "sites": "Situs", "managed": "Managed rules", "bots": "Bot", "challenge": "Challenge",
	"auto_ban": "Ban otomatis", "access": "Akses IP", "lists": "List IP", "rules": "Rule kustom", "rate_limits": "Rate limit",
	"auto_attack": "Mode serangan otomatis", "hotlink": "Anti-hotlink", "headers": "Header keamanan", "pages": "Halaman", "notify": "Notifikasi", "geoip_auto": "Pembaruan GeoIP otomatis",
}

var levelNames = map[string]string{"off": "Mati", "low": "Rendah", "medium": "Sedang", "high": "Tinggi", UnderAttack: "Sedang diserang"}

// Diff describes in a few words what changed, without revealing values.
func Diff(a, b *Policy) []string {
	x, y := tree(a), tree(b)
	var out []string
	for key, label := range sections {
		if reflect.DeepEqual(x[key], y[key]) {
			continue
		}
		old, isList := x[key].([]any)
		cur, isList2 := y[key].([]any)
		if key == "security_level" {
			out = append(out, label+": "+levelNames[a.SecurityLevel]+" → "+levelNames[b.SecurityLevel])
			continue
		}
		if !isList && !isList2 {
			out = append(out, label+" diubah")
			continue
		}
		was, is := byName(old), byName(cur)
		n := len(out)
		for k, v := range is {
			if o, ok := was[k]; !ok {
				out = append(out, label+": "+k+" ditambahkan")
			} else if !reflect.DeepEqual(o, v) {
				out = append(out, label+": "+k+" diubah")
			}
		}
		for k := range was {
			if _, ok := is[k]; !ok {
				out = append(out, label+": "+k+" dihapus")
			}
		}
		if len(out) == n {
			out = append(out, label+": urutan diubah")
		}
	}
	sort.Strings(out)
	return out
}

func tree(p *Policy) map[string]any {
	j, _ := json.Marshal(p)
	var m map[string]any
	json.Unmarshal(j, &m)
	for k, v := range m {
		if v == nil {
			m[k] = []any{}
		}
		prune(v)
	}
	return m
}

// prune removes empty lists, which are null or [] depending on where a policy came from.
func prune(v any) {
	switch v := v.(type) {
	case []any:
		for _, it := range v {
			prune(it)
		}
	case map[string]any:
		for k, it := range v {
			if l, ok := it.([]any); it == nil || ok && len(l) == 0 {
				delete(v, k)
			}
		}
	}
}

func byName(list []any) map[string]any {
	out := map[string]any{}
	for _, it := range list {
		m, _ := it.(map[string]any)
		for _, k := range []string{"name", "value", "hosts"} {
			switch v := m[k].(type) {
			case string:
				out[v] = it
			case []any:
				var s []string
				for _, h := range v {
					s = append(s, h.(string))
				}
				out[strings.Join(s, ", ")] = it
			default:
				continue
			}
			break
		}
	}
	return out
}
