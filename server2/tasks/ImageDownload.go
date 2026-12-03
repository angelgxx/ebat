package tasks

import (
	"fmt"
	"strings"
)

func ImageDownloadWithUrl(agentID, url string) error {
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return fmt.Errorf("error parse url")
	}
	fmt.Println("url : ", url)
	task := map[string]any{
		"stage_url": map[string]any{
			"url": url,
		},
	}
	if err := TaskAdd(agentID, task); err != nil {
		return err
	}
	return nil
}
