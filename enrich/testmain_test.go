package enrich

import (
	"os"
	"testing"

	"github.com/SameerEmVi/emvi/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
