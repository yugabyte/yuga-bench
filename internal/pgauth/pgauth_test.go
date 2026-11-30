package pgauth

import "testing"

func TestScramReferenceVector(t *testing.T) {
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	got, err := ScramSHA256("pencil", salt, 4096)
	if err != nil {
		t.Fatal(err)
	}
	// Computed independently with Python hashlib/hmac.
	want := "SCRAM-SHA-256$4096:AAECAwQFBgcICQoLDA0ODw==$zHCdol2044/ZyWzPLi7oxApCkamKw9Z+E4U/QApd/5Y=:dd5peBOitVnLNFu7VmwP+HiDaaw4OUCv396eVCWhYiE="
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if !Matches(want, "any", "pencil") || Matches(want, "any", "pencil2") {
		t.Fatal("Matches disagrees with the reference vector")
	}
}

func TestMatches(t *testing.T) {
	v, err := ScramSHA256("yugabyte", nil, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if !Matches(v, "yugabyte", "yugabyte") || Matches(v, "yugabyte", "other") {
		t.Fatal("SCRAM round trip")
	}
	m := MD5("yugabyte", "yugabyte")
	if !Matches(m, "yugabyte", "yugabyte") || Matches(m, "postgres", "yugabyte") {
		t.Fatal("md5")
	}
	for _, bad := range []string{"", "plain", "SCRAM-SHA-256$x:y$z", "SCRAM-SHA-256$4096:!!$a:b", "SCRAM-SHA-256$0:AA==$AA==:AA=="} {
		if Matches(bad, "u", "p") {
			t.Errorf("%q should not match", bad)
		}
	}
}
