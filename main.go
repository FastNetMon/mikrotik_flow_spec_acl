package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"

	"log"
	"os"

	"github.com/fastnetmon/fastnetmon-go"
	"golang.org/x/crypto/ssh"
)

const DEFAULT_LOG_FILE = "/var/log/fastnetmon/fastnetmon_mikrotik_flow_spec_acl.log"

var fastLogger = log.New(os.Stderr, fmt.Sprintf(" %d ", os.Getpid()), log.LstdFlags)

type Configuration struct {
	LogPath     string `json:"log_path" fastnetmon_type:"string"`
	SSHHost     string `json:"ssh_host"`
	SSHPort     uint   `json:"ssh_port"`
	SSHUser     string `json:"ssh_user"`
	SSHPassword string `json:"ssh_password"`
	SSHKeyPath  string `json:"ssh_key_path"`
	ChainName   string `json:"chain_name"`
}

// For --version flag
var (
	version   = "dev"
	commit    = "none"
	buildDate = ""
)

func main() {
	versionFlag := flag.Bool("version", false, "show version")
	connectionCheckFlag := flag.Bool("check", false, "check connection")
	cleanRecordsFlag := flag.Bool("clean-rules", false, "clean added rules")
	flag.Parse()
	if *versionFlag {
		fmt.Printf("Version: %s commit: %s build_date: %s", version, commit, buildDate)
		os.Exit(0)
	}

	configuationFilePath := os.Getenv("MIKROTIK_FLOW_SPEC_ACL_CONFIG")
	if configuationFilePath == "" {
		configuationFilePath = "/etc/fastnetmon_mikrotik_flow_spec_acl.json"
	}

	conf, err := LoadConfig(configuationFilePath)
	if err != nil {
		fastLogger.Fatalf("Cannot load config: %v", err)
	}

	// Specify log file if customer did not provide it
	if conf.LogPath == "" {
		conf.LogPath = DEFAULT_LOG_FILE
	}

	// Init logger
	logFile, err := os.OpenFile(conf.LogPath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0666)
	if err != nil {
		fastLogger.Fatalf("Cannot open log file: %v", err)
	}
	defer logFile.Close()

	multiWriter := io.MultiWriter(os.Stdout, logFile)
	fastLogger.SetOutput(multiWriter)

	// TODO Check mimial needed fields have values

	var sshKeyData []byte
	if conf.SSHKeyPath != "" {
		sshKeyData, err = os.ReadFile(conf.SSHKeyPath)
		if err != nil {
			fastLogger.Fatalf("Cannot read SSH key file: %v", err)
		}
	}

	if *connectionCheckFlag {
		fastLogger.Printf("Connection check for host: %s", conf.SSHHost)
		fastLogger.Println("Check IPv4 chain")
		testCommand := fmt.Sprintf("/ip firewall raw print  count-only  where chain=prerouting and jump-target=%s and !disabled",
			conf.ChainName)
		output, err := executeSSHCommand(conf.SSHHost, conf.SSHPort,
			conf.SSHUser, conf.SSHPassword, string(sshKeyData), testCommand)
		if err != nil {
			fastLogger.Fatalf("Error executing SSH command: %v", err)
		}

		output = strings.TrimSpace(output)
		fastLogger.Printf("SSH command output: %s", output)

		if output != "1" {
			fmt.Fprintf(os.Stderr, "Wrong output %s, look like we don't have chain %s", output, conf.ChainName)
		}

		fastLogger.Println("Check IPv6 chain")
		testCommand = fmt.Sprintf("/ipv6 firewall raw print  count-only  where chain=prerouting and jump-target=%s and !disabled",
			conf.ChainName)
		output, err = executeSSHCommand(conf.SSHHost, conf.SSHPort,
			conf.SSHUser, conf.SSHPassword, string(sshKeyData), testCommand)
		if err != nil {
			fastLogger.Fatalf("Error executing SSH command: %v", err)
		}

		output = strings.TrimSpace(output)
		fastLogger.Printf("SSH command output: %s", output)

		if output != "1" {
			fmt.Fprintf(os.Stderr, "Wrong output %s, look like we don't have chain %s", output, conf.ChainName)
		}

		os.Exit(0)
	}

	if *cleanRecordsFlag {
		command := fmt.Sprintf("/ip firewall raw remove [find where chain=%s]", conf.ChainName)
		fastLogger.Printf("Executing on %s SSH command: %s", conf.SSHHost, command)
		output, err := executeSSHCommand(conf.SSHHost, conf.SSHPort, conf.SSHUser,
			conf.SSHPassword, string(sshKeyData), command)
		if err != nil {
			fastLogger.Printf("Error executing SSH command: %v", err)
		}
		fastLogger.Printf("SSH command output: %s", output)

		command = fmt.Sprintf("/ipv6 firewall raw remove [find where chain=%s]", conf.ChainName)
		fastLogger.Printf("Executing on %s SSH command: %s", conf.SSHHost, command)
		output, err = executeSSHCommand(conf.SSHHost, conf.SSHPort, conf.SSHUser,
			conf.SSHPassword, string(sshKeyData), command)
		if err != nil {
			fastLogger.Printf("Error executing SSH command: %v", err)
		}
		fastLogger.Printf("SSH command output: %s", output)
		os.Exit(0)
	}

	fastLogger.Printf("Prepared to read data from stdin")

	stdinData, err := io.ReadAll(os.Stdin)
	if err != nil {
		fastLogger.Fatalf("Cannot read data from stdin")
	}

	callbackData := fastnetmon.CallbackDetails{}

	fastLogger.Printf("Callback raw data: %s", string(stdinData))

	err = json.Unmarshal(stdinData, &callbackData)
	if err != nil {
		fastLogger.Fatalf("Cannot decode callback: %v", err)
	}

	fastLogger.Printf("Action: %s", callbackData.Action)

	if callbackData.AlertScope != "host" {
		fastLogger.Fatalf("Unknown scope: %s Only host scope is supported", callbackData.AlertScope)
	}

	fastLogger.Printf("Flow Spec rules: %+v", callbackData.FlowSpecRules)

	if len(callbackData.FlowSpecRules) == 0 {
		fastLogger.Fatalf("Empty list of Flow Spec rules")
	}

	// We have at least one rule. Our core does not return more then one
	flowSpecRule := callbackData.FlowSpecRules[0]
	uuid := callbackData.AttackDetails.AttackUUID

	switch callbackData.Action {
	case "partial_block":
		command, err := flowSpecRuleToFirewallCommandAdd(flowSpecRule, uuid, conf.ChainName)
		if err != nil {
			fastLogger.Fatalf("Cannot generate Firewall command: %v\n", err)
		}
		fastLogger.Printf("Executing on %s SSH command: %s", conf.SSHHost, command)
		output, err := executeSSHCommand(conf.SSHHost, conf.SSHPort, conf.SSHUser,
			conf.SSHPassword, string(sshKeyData), command)
		if err != nil {
			fastLogger.Fatalf("Error executing SSH command: %v", err)
		}
		fastLogger.Printf("SSH command output: %s", output)
	case "partial_unblock":
		// /ip/firewall/raw/print count-only  where  chain=fastnetmon  and  comment="c9493972-0ec6-411c-86df-1dbaa6df331f"
		command, err := flowSpecRuleToFirewallCommandRemove(flowSpecRule, uuid, conf.ChainName)
		if err != nil {
			fastLogger.Fatalf("Cannot generate Firewall command: %v\n", err)
		}
		fastLogger.Printf("Executing on %s SSH command: %s", conf.SSHHost, command)
		output, err := executeSSHCommand(conf.SSHHost, conf.SSHPort, conf.SSHUser,
			conf.SSHPassword, string(sshKeyData), command)
		if err != nil {
			fastLogger.Fatalf("Error executing SSH command: %v", err)
		}
		fastLogger.Printf("SSH command output: %s", output)

	default:
		fastLogger.Fatalf("Unknown action: %s", callbackData.Action)

	}

}

func LoadConfig(path string) (conf Configuration, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		err = fmt.Errorf("Cannot open file %s: %v", path, err)
		return
	}
	err = json.Unmarshal(data, &conf)
	if err != nil {
		err = fmt.Errorf("Cannot decode configuration file %s: %v", path, err)
	}
	return
}

func executeSSHCommand(host string, port uint, user string, password string, key string, command string) (string, error) {
	var auth []ssh.AuthMethod

	if key != "" {
		signer, err := ssh.ParsePrivateKey([]byte(key))
		if err != nil {
			return "", err
		}
		auth = append(auth, ssh.PublicKeys(signer))
	} else if password != "" {
		auth = append(auth, ssh.Password(password))
	} else {
		return "", fmt.Errorf("no authentication method provided")
	}

	config := &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	addr := fmt.Sprintf("%s:%d", host, port)

	client, err := ssh.Dial("tcp", addr, config)

	if err != nil {
		return "", err
	}
	defer client.Close()

	session, err := client.NewSession()

	if err != nil {
		return "", err
	}

	defer session.Close()

	output, err := session.CombinedOutput(command)

	if err != nil {
		return string(output), fmt.Errorf("SSH command failed: %v, output: %s", err, output)
	}

	// fast_logger.Printf("SSH command output: %s", output)
	return string(output), nil
}

func flowSpecRuleToFirewallCommandAdd(rule fastnetmon.FlowSpecRule, uuid, chainName string) (firewallCommand string, err error) {
	ipProto := "ip"
	ipv6 := false
	if strings.Contains(rule.SourcePrefix, ":") || strings.Contains(rule.DestinationPrefix, ":") {
		ipProto = "ipv6"
		ipv6 = true
	}
	// Validate prefix?
	if err := validatePrefixIPVersion(rule.SourcePrefix, ipv6, "source"); err != nil {
		return "", err
	}

	if err := validatePrefixIPVersion(rule.DestinationPrefix, ipv6, "destination"); err != nil {
		return "", err
	}

	if rule.ActionType != "discard" {
		err = fmt.Errorf("unsupported action type '%s', we support only discard", rule.ActionType)
		return
	}
	command := fmt.Sprintf("/%s firewall raw add chain=%s action=drop", ipProto, chainName)
	// We need uuid - without it we cannot unblock it
	command += " comment=" + uuid

	if rule.SourcePrefix != "" {
		command += " src-address=" + rule.SourcePrefix
	}

	if rule.DestinationPrefix != "" {
		command += " dst-address=" + rule.DestinationPrefix
	}

	if len(rule.Protocols) > 1 {
		err = fmt.Errorf("multiple protocols specified, only one is supported")
		return
	}

	if len(rule.Protocols) == 1 {
		command += " protocol=" + rule.Protocols[0]
	}

	if len(rule.SourcePorts) > 0 {
		command += " src-port=" + JoinUint(rule.SourcePorts)
	}

	if len(rule.DestinationPorts) > 0 {
		command += " dst-port=" + JoinUint(rule.DestinationPorts)
	}

	firewallCommand = command
	return
}

func JoinUint(ports []uint) (result string) {
	var p []string
	ports = slices.Clone(ports)
	slices.Sort(ports)
	for _, port := range ports {
		p = append(p, strconv.FormatUint(uint64(port), 10))
	}

	return strings.Join(p, ",")
}

func validatePrefixIPVersion(prefix string, ipv6 bool, prefixType string) error {
	if prefix == "" {
		return nil
	}

	ip, _, err := net.ParseCIDR(prefix)
	if err != nil {
		return fmt.Errorf("invalid %s prefix: %s", prefixType, prefix)
	}

	isIPv4Prefix := ip.To4() != nil

	if ipv6 && isIPv4Prefix {
		return fmt.Errorf("%s prefix %s is IPv4 but ipv6 ACL requested", prefixType, prefix)
	}

	if !ipv6 && !isIPv4Prefix {
		return fmt.Errorf("%s prefix %s is IPv6 but ipv4 ACL requested", prefixType, prefix)
	}

	return nil
}

func flowSpecRuleToFirewallCommandRemove(rule fastnetmon.FlowSpecRule, uuid, chainName string) (firewallCommand string, err error) {
	ipProto := "ip"
	if strings.Contains(rule.SourcePrefix, ":") || strings.Contains(rule.DestinationPrefix, ":") {
		ipProto = "ipv6"
	}

	firewallCommand = fmt.Sprintf("/%s firewall raw remove [find where chain=%s and comment=%s]",
		ipProto, chainName, uuid)
	return
}
