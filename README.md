# FastNetMon MikroTik FlowSpec Firewall integration

This tool implements FlowSpec-like mitigation on MikroTik routers using RAW firewall rules over SSH. It supports RouterOS v6 and v7, IPv4 and IPv6, and the `discard` action.

## MikroTik configuration

Create a dedicated user for FastNetMon:

```routeros
/user group add name=fastnetmon policy=ssh,read,write
/user add name=fastnetmon group=fastnetmon password="YOUR_PASSWORD"
```

Alternatively, you can use SSH key authentication:

```routeros
/user ssh-keys import user=fastnetmon public-key-file=fastnetmon.pub
```

Create dedicated RAW firewall chains by adding the following jump rules:

```routeros
/ip firewall raw add chain=prerouting action=jump jump-target=fastnetmon
/ipv6 firewall raw add chain=prerouting action=jump jump-target=fastnetmon
```

On RouterOS v6, the IPv6 package must be enabled to use IPv6 mitigation.

Please note that FastNetMon must have exclusive control over these dedicated chains.

## FastNetMon configuration

Create `/etc/fastnetmon_mikrotik_flow_spec_acl.json` with the following content:

```json
{
    "log_path": "/var/log/fastnetmon/fastnetmon_mikrotik_flow_spec_acl.log",
    "ssh_host": "10.0.0.1",
    "ssh_port": 22,
    "ssh_user": "fastnetmon",
    "ssh_password": "",
    "ssh_key_path": "/etc/mikrotik_flow_spec_acl_ssh_private.key",
    "chain_name": "fastnetmon"
}
```

Disable currently unsupported filtering options and enable JSON-based callback scripts in FastNetMon:

```bash
sudo fcli set main flow_spec_do_not_process_ip_fragmentation_flags_field true
sudo fcli set main flow_spec_do_not_process_length_field true
sudo fcli set main flow_spec_do_not_process_tcp_flags_field true

sudo fcli set main notify_script_enabled enable
sudo fcli set main notify_script_format json
sudo fcli set main notify_script_path /opt/fastnetmon_mikrotik_flow_spec_acl
sudo fcli commit
```

## Connection check

To verify SSH connectivity and the presence of the required firewall jump rules:

```bash
sudo /opt/fastnetmon_mikrotik_flow_spec_acl -check
```

## Emergency cleanup

To remove all firewall rules from the configured FastNetMon chains:

```bash
sudo /opt/fastnetmon_mikrotik_flow_spec_acl -clean-rules
```

**Warning:** This command removes all rules from the configured chains, including active mitigation rules. Jump rules in the `prerouting` chains remain intact.

## Limitations

- Only the `discard` action is supported.
- IP fragmentation flags, packet length and TCP flags are not currently supported by this integration and must be disabled in FastNetMon configuration.
- FastNetMon must have exclusive control over the configured RAW firewall chains.
- RouterOS user permissions cannot be restricted to a specific firewall chain. Restrict SSH access to the FastNetMon server whenever possible.
