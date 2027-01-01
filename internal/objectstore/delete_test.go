package objectstore_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"rampart/internal/objectstore"
)

// fakeS3 answers the two calls of Delete and keeps what was deleted, as "<path>?<version>".
func fakeS3(t *testing.T, list func(w http.ResponseWriter, r *http.Request), del func(w http.ResponseWriter, r *http.Request)) (*objectstore.S3, *[]string) {
	t.Helper()
	deleted := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Has("versions"):
			list(w, r)
		case r.Method == http.MethodDelete:
			*deleted = append(*deleted, r.URL.Path+"?"+r.URL.Query().Get("versionId"))
			if del != nil {
				del(w, r)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	s, err := objectstore.NewS3(t.Context(), objectstore.S3Config{Endpoint: srv.URL, Bucket: "raw", AccessKey: "a", SecretKey: "b", UsePathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	return s, deleted
}

func s3Error(status int, code string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		if code != "" {
			_, _ = fmt.Fprintf(w, "<Error><Code>%s</Code><Message>no</Message></Error>", code)
		}
	}
}

func s3List(body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprintf(w, "<ListVersionsResult>%s</ListVersionsResult>", body)
	}
}

func TestDelete_AStoreWithoutVersions(t *testing.T) {
	for name, list := range map[string]func(http.ResponseWriter, *http.Request){
		"not implemented":       s3Error(http.StatusNotImplemented, "NotImplemented"),
		"method not allowed":    s3Error(http.StatusMethodNotAllowed, "MethodNotAllowed"),
		"501 without a body":    s3Error(http.StatusNotImplemented, ""),
		"nothing under the key": s3List(""),
	} {
		t.Run(name, func(t *testing.T) {
			s, deleted := fakeS3(t, list, nil)
			if err := s.Delete(t.Context(), "r/1"); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(*deleted, []string{"/raw/r/1?"}) {
				t.Errorf("%v", *deleted)
			}
		})
	}
}

func TestDelete_EveryVersionOfTheKeyAndNoOther(t *testing.T) {
	page := 0
	s, deleted := fakeS3(t, func(w http.ResponseWriter, r *http.Request) {
		page++
		if page == 1 {
			s3List(`<IsTruncated>true</IsTruncated><NextKeyMarker>r/1</NextKeyMarker><NextVersionIdMarker>v2</NextVersionIdMarker>
				<Version><Key>r/1</Key><VersionId>v2</VersionId></Version><DeleteMarker><Key>r/1</Key><VersionId>m1</VersionId></DeleteMarker>`)(w, r)
			return
		}
		if r.URL.Query().Get("version-id-marker") != "v2" {
			t.Errorf("the second page: %s", r.URL.RawQuery)
		}
		s3List(`<Version><Key>r/1</Key><VersionId>v1</VersionId></Version><Version><Key>r/10</Key><VersionId>x</VersionId></Version>`)(w, r)
	}, nil)
	if err := s.Delete(t.Context(), "r/1"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*deleted, []string{"/raw/r/1?v2", "/raw/r/1?m1", "/raw/r/1?v1"}) {
		t.Errorf("%v", *deleted)
	}
}

func TestDelete_ARefusalIsAnError(t *testing.T) {
	one := s3List(`<Version><Key>r/1</Key><VersionId>v1</VersionId></Version>`)
	s, deleted := fakeS3(t, s3Error(http.StatusForbidden, "AccessDenied"), nil)
	if err := s.Delete(t.Context(), "r/1"); err == nil || len(*deleted) != 0 {
		t.Errorf("the versions may not be listed: %v %v", err, *deleted)
	}
	s, _ = fakeS3(t, one, s3Error(http.StatusForbidden, "AccessDenied"))
	if err := s.Delete(t.Context(), "r/1"); err == nil || !strings.Contains(err.Error(), "v1") {
		t.Errorf("the version may not be deleted: %v", err)
	}
	s, _ = fakeS3(t, one, s3Error(http.StatusNotFound, "NoSuchVersion"))
	if err := s.Delete(t.Context(), "r/1"); err != nil {
		t.Errorf("a version that is already gone: %v", err)
	}
	s, _ = fakeS3(t, s3Error(http.StatusNotFound, "NoSuchBucket"), nil)
	if err := s.Delete(t.Context(), "r/1"); err != nil {
		t.Errorf("a bucket that is gone: %v", err)
	}
}
