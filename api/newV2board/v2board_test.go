package newV2board_test

import (
	"testing"

	"github.com/OpenWayz/XrayR/api"
	"github.com/OpenWayz/XrayR/api/newV2board"
)

func CreateClient() api.API {
	apiConfig := &api.Config{
		APIHost:  "http://localhost:9897",
		Key:      "qwertyuiopasdfghjkl",
		NodeID:   1,
		NodeType: "V2ray",
	}
	client := newV2board.New(apiConfig)
	return client
}

func TestGetV2rayNodeInfo(t *testing.T) {
	client := CreateClient()
	nodeInfo, err := client.GetNodeInfo()
	if err != nil {
		t.Error(err)
	}
	t.Log(nodeInfo)
}

func TestGetSSNodeInfo(t *testing.T) {
	apiConfig := &api.Config{
		APIHost:  "http://127.0.0.1:668",
		Key:      "qwertyuiopasdfghjkl",
		NodeID:   1,
		NodeType: "Shadowsocks",
	}
	client := newV2board.New(apiConfig)
	nodeInfo, err := client.GetNodeInfo()
	if err != nil {
		t.Error(err)
	}
	t.Log(nodeInfo)
}

func TestGetTrojanNodeInfo(t *testing.T) {
	apiConfig := &api.Config{
		APIHost:  "http://127.0.0.1:668",
		Key:      "qwertyuiopasdfghjkl",
		NodeID:   1,
		NodeType: "Trojan",
	}
	client := newV2board.New(apiConfig)
	nodeInfo, err := client.GetNodeInfo()
	if err != nil {
		t.Error(err)
	}
	t.Log(nodeInfo)
}

func TestGetUserList(t *testing.T) {
	client := CreateClient()

	userList, err := client.GetUserList()
	if err != nil {
		t.Error(err)
	}

	t.Log(userList)
}

func TestReportReportUserTraffic(t *testing.T) {
	client := CreateClient()
	userList, err := client.GetUserList()
	if err != nil {
		t.Error(err)
	}
	generalUserTraffic := make([]api.UserTraffic, len(*userList))
	for i, userInfo := range *userList {
		generalUserTraffic[i] = api.UserTraffic{
			UID:      userInfo.UID,
			Upload:   114514,
			Download: 114514,
		}
	}
	// client.Debug()
	err = client.ReportUserTraffic(&generalUserTraffic)
	if err != nil {
		t.Error(err)
	}
}

func TestConnectLimitConfig(t *testing.T) {
	// Default when ConnectLimit is nil
	cDefault := newV2board.New(&api.Config{APIHost: "http://127.0.0.1:667", Key: "k", NodeID: 1, NodeType: "V2ray"})
	if cDefault.ConnectLimit != 0 {
		t.Fatalf("expected default ConnectLimit 0, got %d", cDefault.ConnectLimit)
	}

	// Explicit 0 (unlimited)
	zero := 0
	cZero := newV2board.New(&api.Config{APIHost: "http://127.0.0.1:667", Key: "k", NodeID: 1, NodeType: "V2ray", ConnectLimit: &zero})
	if cZero.ConnectLimit != 0 {
		t.Fatalf("expected ConnectLimit 0, got %d", cZero.ConnectLimit)
	}

	// Explicit 600
	custom := 600
	cCustom := newV2board.New(&api.Config{APIHost: "http://127.0.0.1:667", Key: "k", NodeID: 1, NodeType: "V2ray", ConnectLimit: &custom})
	if cCustom.ConnectLimit != 600 {
		t.Fatalf("expected ConnectLimit 600, got %d", cCustom.ConnectLimit)
	}
}

func TestGetNodeRule(t *testing.T) {
	client := CreateClient()
	client.Debug()
	ruleList, err := client.GetNodeRule()
	if err != nil {
		t.Error(err)
	}

	t.Log(ruleList)
}
