package newV2board

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/bitly/go-simplejson"
	"github.com/go-resty/resty/v2"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/OpenWayz/XrayR/api"
	"github.com/vmihailenco/msgpack"
)

// APIClient create an api client to the panel.
type APIClient struct {
	client        *resty.Client
	APIHost       string
	NodeID        int
	Key           string
	NodeType      string
	EnableVless   bool
	VlessFlow     string
	SpeedLimit    float64
	DeviceLimit   int
	ConnectLimit  int
	LocalRuleList []api.DetectRule
	resp          atomic.Value
	eTags         map[string]string
}

// New create an api instance
func New(apiConfig *api.Config) *APIClient {
	client := resty.New()
	client.SetRetryCount(3)
	if apiConfig.Timeout > 0 {
		client.SetTimeout(time.Duration(apiConfig.Timeout) * time.Second)
	} else {
		client.SetTimeout(5 * time.Second)
	}
	client.OnError(func(req *resty.Request, err error) {
		if v, ok := err.(*resty.ResponseError); ok {
			// v.Response contains the last response from the server
			// v.Err contains the original error
			log.Print(v.Err)
		}
	})
	client.SetBaseURL(apiConfig.APIHost)

	// Create Key for each requests
	nodeType_for_requests := func() string {
		if apiConfig.NodeType == "V2ray" && apiConfig.EnableVless {
			return "vless"
		} else {
			return apiConfig.NodeType
		}
	}()

	client.SetQueryParams(map[string]string{
		"node_id":   strconv.Itoa(apiConfig.NodeID),
		"node_type": strings.ToLower(nodeType_for_requests),
		"token":     apiConfig.Key,
	})
	// Read local rule list
	localRuleList := readLocalRuleList(apiConfig.RuleListPath)
	connectLimit := 0
	if apiConfig.ConnectLimit != nil {
		connectLimit = *apiConfig.ConnectLimit
	}
	apiClient := &APIClient{
		client:        client,
		NodeID:        apiConfig.NodeID,
		Key:           apiConfig.Key,
		APIHost:       apiConfig.APIHost,
		NodeType:      apiConfig.NodeType,
		EnableVless:   apiConfig.EnableVless,
		VlessFlow:     apiConfig.VlessFlow,
		SpeedLimit:    apiConfig.SpeedLimit,
		DeviceLimit:   apiConfig.DeviceLimit,
		ConnectLimit:  connectLimit,
		LocalRuleList: localRuleList,
		eTags:         make(map[string]string),
	}
	return apiClient
}

// readLocalRuleList reads the local rule list file
func readLocalRuleList(path string) (LocalRuleList []api.DetectRule) {
	LocalRuleList = make([]api.DetectRule, 0)

	if path != "" {
		// open the file
		file, err := os.Open(path)
		// handle errors while opening
		if err != nil {
			log.Printf("Error when opening file: %s", err)
			return LocalRuleList
		}
		defer file.Close()
		fileScanner := bufio.NewScanner(file)

		// read line by line
		for fileScanner.Scan() {
			LocalRuleList = append(LocalRuleList, api.DetectRule{
				ID:      -1,
				Pattern: regexp.MustCompile(fileScanner.Text()),
			})
		}
		// handle first encountered error while reading
		if err := fileScanner.Err(); err != nil {
			log.Fatalf("Error while reading file: %s", err)
			return
		}
	}

	return LocalRuleList
}

// Describe return a description of the client
func (c *APIClient) Describe() api.ClientInfo {
	return api.ClientInfo{APIHost: c.APIHost, NodeID: c.NodeID, Key: c.Key, NodeType: c.NodeType}
}

// Debug set the client debug for client
func (c *APIClient) Debug() {
	c.client.SetDebug(true)
}

func (c *APIClient) assembleURL(path string) string {
	return c.APIHost + path
}

func (c *APIClient) parseResponse(res *resty.Response, path string, err error) (*simplejson.Json, error) {
	if err != nil {
		return nil, fmt.Errorf("request %s failed: %v", c.assembleURL(path), err)
	}

	if res.StatusCode() > 399 {
		return nil, fmt.Errorf("request %s failed: %s, %v", c.assembleURL(path), res.String(), err)
	}

	rtn, err := simplejson.NewJson(res.Body())
	if err != nil {
		return nil, fmt.Errorf("ret %s invalid", res.String())
	}

	return rtn, nil
}

// GetNodeInfo will pull NodeInfo Config from panel
func (c *APIClient) GetNodeInfo() (nodeInfo *api.NodeInfo, err error) {
	server := new(serverConfig)
	path := "/api/v1/server/UniProxy/config"

	res, err := c.client.R().
		SetHeader("If-None-Match", c.eTags["node"]).
		ForceContentType("application/json").
		Get(path)

	// Etag identifier for a specific version of a resource. StatusCode = 304 means no changed
	if res.StatusCode() == 304 {
		return nil, errors.New(api.NodeNotModified)
	}
	// update etag
	if res.Header().Get("Etag") != "" && res.Header().Get("Etag") != c.eTags["node"] {
		c.eTags["node"] = res.Header().Get("Etag")
	}

	nodeInfoResp, err := c.parseResponse(res, path, err)
	if err != nil {
		return nil, err
	}
	b, _ := nodeInfoResp.Encode()
	json.Unmarshal(b, server)

	if server.ServerPort == 0 {
		return nil, errors.New("server port must > 0")
	}

	c.resp.Store(server)

	switch c.NodeType {
	case "V2ray", "Vmess", "Vless":
		nodeInfo, err = c.parseV2rayNodeResponse(server)
	case "Trojan":
		nodeInfo, err = c.parseTrojanNodeResponse(server)
	case "Shadowsocks":
		nodeInfo, err = c.parseSSNodeResponse(server)
	case "AnyTLS":
		nodeInfo, err = c.parseAnytlsNodeResponse(server)
	default:
		return nil, fmt.Errorf("unsupported node type: %s", c.NodeType)
	}

	if err != nil {
		return nil, fmt.Errorf("parse node info failed: %s, \nError: %v", res.String(), err)
	}

	if server.BaseConfig.PullInterval > 0 {
		nodeInfo.PullInterval = server.BaseConfig.PullInterval
	}
	if server.BaseConfig.PushInterval > 0 {
		nodeInfo.PushInterval = server.BaseConfig.PushInterval
	}

	return nodeInfo, nil
}

// GetUserList will pull user form panel
func (c *APIClient) GetUserList() (UserList *[]api.UserInfo, err error) {
    const path = "/api/v1/server/UniProxy/user"

    switch c.NodeType {
    case "V2ray", "Trojan", "AnyTLS", "Shadowsocks", "Vmess", "Vless":
    default:
        return nil, fmt.Errorf("unsupported node type: %s", c.NodeType)
    }

    res, err := c.client.R().
        SetHeader("X-Response-Format", "msgpack").
        SetHeader("If-None-Match", c.eTags["users"]).
        SetDoNotParseResponse(true).
        Get(path)

    if err != nil {
        return nil, fmt.Errorf("request failed: %v", err)
    }

	// Etag identifier for a specific version of a resource. StatusCode = 304 means no changed
    if res.StatusCode() == 304 {
        return nil, errors.New(api.UserNotModified)
    }

	// update etag
    if etag := res.Header().Get("Etag"); etag != "" {
        c.eTags["users"] = etag
    }

    type userInfoMsgpack struct {
        Id         int    `msgpack:"id" json:"id"`
        Uuid       string `msgpack:"uuid" json:"uuid"`
        SpeedLimit int    `msgpack:"speed_limit" json:"speed_limit"`
    }
    type responseData struct {
        Users []userInfoMsgpack `msgpack:"users" json:"users"`
    }

    defer res.RawResponse.Body.Close()

    var resp responseData

    contentType := res.Header().Get("Content-Type")

    if strings.Contains(contentType, "msgpack") {
        decoder := msgpack.NewDecoder(res.RawResponse.Body)
        if err := decoder.Decode(&resp); err != nil {
            return nil, fmt.Errorf("msgpack decode error: %v", err)
        }
    } else {
        // fallback json
        bodyBytes, err := io.ReadAll(res.RawResponse.Body)
        if err != nil {
            return nil, fmt.Errorf("read body error: %v", err)
        }
        if err := json.Unmarshal(bodyBytes, &resp); err != nil {
            return nil, fmt.Errorf("json decode error: %v", err)
        }
    }

    // Allow empty user list
    if resp.Users == nil {
        empty := make([]api.UserInfo, 0)
		log.Println("User list is empty")
        return &empty, nil
    }

    result := make([]api.UserInfo, 0, len(resp.Users))
    for _, u := range resp.Users {
        user := api.UserInfo{
            UID:  u.Id,
            UUID: u.Uuid,
        }

        if c.SpeedLimit > 0 {
            user.SpeedLimit = uint64(c.SpeedLimit * 1000000 / 8)
        } else {
            user.SpeedLimit = uint64(u.SpeedLimit * 1000000 / 8)
        }

        if c.DeviceLimit > 0 {
            user.DeviceLimit = c.DeviceLimit
        }

        user.ConnectLimit = c.ConnectLimit

        user.Email = user.UUID + "@v2board.user"
        if c.NodeType == "Shadowsocks" {
            user.Passwd = user.UUID
        }

        result = append(result, user)
    }

    return &result, nil
}

// ReportUserTraffic reports the user traffic
func (c *APIClient) ReportUserTraffic(userTraffic *[]api.UserTraffic) error {
	path := "/api/v1/server/UniProxy/push"

	// json structure: {uid1: [u, d], uid2: [u, d], uid1: [u, d], uid3: [u, d]}
	data := make(map[int][]int64, len(*userTraffic))
	for _, traffic := range *userTraffic {
		data[traffic.UID] = []int64{traffic.Upload, traffic.Download}
	}

	res, err := c.client.R().SetBody(data).ForceContentType("application/json").Post(path)
	_, err = c.parseResponse(res, path, err)
	if err != nil {
		return err
	}

	return nil
}

// GetNodeRule implements the API interface
func (c *APIClient) GetNodeRule() (*[]api.DetectRule, error) {
	routes := c.resp.Load().(*serverConfig).Routes

	ruleList := c.LocalRuleList

	for i := range routes {
		if routes[i].Action == "block" {
			ruleList = append(ruleList, api.DetectRule{
				ID:      i,
				Pattern: regexp.MustCompile(strings.Join(routes[i].Match, "|")),
			})
		}
	}

	return &ruleList, nil
}

// ReportNodeStatus implements the API interface
func (c *APIClient) ReportNodeStatus(nodeStatus *api.NodeStatus) (err error) {
	return nil
}

// ReportNodeOnlineUsers implements the API interface
func (c *APIClient) ReportNodeOnlineUsers(onlineUserList *[]api.OnlineUser) error {
	return nil
}

// ReportIllegal implements the API interface
func (c *APIClient) ReportIllegal(detectResultList *[]api.DetectResult) error {
	return nil
}

// parseTrojanNodeResponse parse the response for the given nodeInfo format
func (c *APIClient) parseTrojanNodeResponse(s *serverConfig) (*api.NodeInfo, error) {
	var (
		host   string
		header json.RawMessage
	)
	transportProtocol := func() string {
		if s.Network == "" {
			return "tcp"
		} else {
			return s.Network
		}
	}()
	switch transportProtocol {
	case "ws":
		if s.NetworkSettings.Headers != nil {
			if httpHeader, err := s.NetworkSettings.Headers.MarshalJSON(); err != nil {
				return nil, err
			} else {
				b, _ := simplejson.NewJson(httpHeader)
				host = b.Get("Host").MustString()
			}
		}
	case "tcp":
		if s.NetworkSettings.Header != nil {
			if httpHeader, err := s.NetworkSettings.Header.MarshalJSON(); err != nil {
				return nil, err
			} else {
				header = httpHeader
			}
		}
	}
	// Create GeneralNodeInfo
	nodeInfo := &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		TransportProtocol: transportProtocol,
		Path:              s.NetworkSettings.Path,
		EnableTLS:         true,
		Host:              host,
		Header:            header,
		ServiceName:       s.NetworkSettings.ServiceName,
		NameServerConfig:  s.parseDNSConfig(),
	}
	return nodeInfo, nil
}

func (c *APIClient) parseAnytlsNodeResponse(s *serverConfig) (*api.NodeInfo, error) {
	transportProtocol := "tcp"

	// Create GeneralNodeInfo
	nodeInfo := &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		TransportProtocol: transportProtocol,
		EnableTLS:         true,
		ServerNames:       []string{s.ServerName}, // 对应面板下发的 server_name (SNI)
		PaddingScheme:     s.PaddingScheme,    	   // 对应面板下发的 padding_scheme
		NameServerConfig:  s.parseDNSConfig(),     // XrayR 通用的 DNS 配置解析
	}

	return nodeInfo, nil
}

// parseSSNodeResponse parse the response for the given nodeInfo format
func (c *APIClient) parseSSNodeResponse(s *serverConfig) (*api.NodeInfo, error) {
	var header json.RawMessage

	if s.Obfs == "http" {
		path := "/"
		if p := s.ObfsSettings.Path; p != "" {
			if strings.HasPrefix(p, "/") {
				path = p
			} else {
				path += p
			}
		}
		h := simplejson.New()
		h.Set("type", "http")
		h.SetPath([]string{"request", "path"}, path)
		header, _ = h.Encode()
	}
	// Create GeneralNodeInfo
	return &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		TransportProtocol: "tcp",
		CypherMethod:      s.Cipher,
		ServerKey:         s.ServerKey, // shadowsocks2022 share key
		NameServerConfig:  s.parseDNSConfig(),
		Header:            header,
	}, nil
}

// parseV2rayNodeResponse parse the response for the given nodeInfo format
func (c *APIClient) parseV2rayNodeResponse(s *serverConfig) (*api.NodeInfo, error) {
	var (
		host          string
		header        json.RawMessage
		enableTLS     bool
		enableREALITY bool
		dest          string
	)
	if s.TlsSettings.Dest != "" {
		dest = s.TlsSettings.Dest
	} else {
		dest = s.TlsSettings.Sni
	}
	realityconfig := api.REALITYConfig{
		Dest:             dest + ":" + s.TlsSettings.ServerPort,
		ProxyProtocolVer: s.TlsSettings.Xver,
		ServerNames:      []string{s.TlsSettings.Sni},
		PrivateKey:       s.TlsSettings.PrivateKey,
		ShortIds:         []string{s.TlsSettings.ShortId},
	}
	switch s.Network {
	case "ws":
		if s.NetworkSettings.Headers != nil {
			if httpHeader, err := s.NetworkSettings.Headers.MarshalJSON(); err != nil {
				return nil, err
			} else {
				b, _ := simplejson.NewJson(httpHeader)
				host = b.Get("Host").MustString()
			}
		}
	case "tcp":
		if s.NetworkSettings.Header != nil {
			if httpHeader, err := s.NetworkSettings.Header.MarshalJSON(); err != nil {
				return nil, err
			} else {
				header = httpHeader
			}
		}
	case "httpupgrade", "xhttp":
		if s.NetworkSettings.Headers != nil {
			if httpHeaders, err := s.NetworkSettings.Headers.MarshalJSON(); err != nil {
				return nil, err
			} else {
				b, _ := simplejson.NewJson(httpHeaders)
				host = b.Get("Host").MustString()
			}
		}
		if s.NetworkSettings.Host != "" {
			host = s.NetworkSettings.Host
		}
	}

	if s.Tls != 0 {
		enableTLS = true
		if s.Tls == 2 {
			enableREALITY = true
		}
	}

	decryption := "none"
	if s.Encryption != "" && s.Encryption != "none" {
		if strings.Contains(s.Encryption, ".") {
			decryption = s.Encryption
		} else if s.EncryptionSettings.PrivateKey != "" {
			mode := s.EncryptionSettings.Mode
			if mode == "" {
				mode = "native"
			}
			ticket := s.EncryptionSettings.Ticket
			if ticket == "" {
				ticket = "600s"
			}
			decryption = fmt.Sprintf("%s.%s.%s.%s", s.Encryption, mode, ticket, s.EncryptionSettings.PrivateKey)
			if s.EncryptionSettings.Padding != "" {
				decryption += "." + s.EncryptionSettings.Padding
			}
		}
	}

	// Create GeneralNodeInfo
	return &api.NodeInfo{
		NodeType:          c.NodeType,
		NodeID:            c.NodeID,
		Port:              uint32(s.ServerPort),
		AlterID:           0,
		TransportProtocol: s.Network,
		EnableTLS:         enableTLS,
		Path:              s.NetworkSettings.Path,
		Host:              host,
		EnableVless:       c.EnableVless,
		VlessFlow:         s.VlessFlow,
		Decryption:        decryption,
		ServiceName:       s.NetworkSettings.ServiceName,
		Header:            header,
		EnableREALITY:     enableREALITY,
		REALITYConfig:     &realityconfig,
		NameServerConfig:  s.parseDNSConfig(),
	}, nil
}

func (s *serverConfig) parseDNSConfig() (nameServerList []*conf.NameServerConfig) {
	for i := range s.Routes {
		if s.Routes[i].Action == "dns" {
			nameServerList = append(nameServerList, &conf.NameServerConfig{
				Address: &conf.Address{Address: net.ParseAddress(s.Routes[i].ActionValue)},
				Domains: s.Routes[i].Match,
			})
		}
	}

	return
}
