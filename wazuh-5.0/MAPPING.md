# From 4.14 to 5.0

How the fields of `ubiquiti_decoders.xml` and the rules of `ubiquiti_rules.xml` look in the 5.0 draft in
this folder. None of this has run on a Wazuh 5.0 server yet.

## Fields

Wazuh 5.0 stores only fields that its schema knows, so names like `unifi_wan_id` cannot stay at the top
level. The draft does two things:

- A value with a matching standard field goes there, for example `source.ip`.
- Every UniFi value is also kept under its 4.14 name in `log.syslog.structured_data.*`. That is the
  schema's free-form place for key/value data from syslog. `unifi_wan_id` becomes
  `log.syslog.structured_data.unifi_wan_id`.

`log.syslog.structured_data` is good for searching and for rule titles. Rules in this folder do not use it
in their conditions, because it is not certain that Wazuh accepts that.

### Fields that change

| 4.14 | 5.0 |
| --- | --- |
| `cef.version` | none; it is always 0 |
| `vendor` | `observer.vendor` (always `Ubiquiti`) |
| `product` | `observer.product`, `event.provider` |
| `device.version` | `observer.version` |
| `event.id` | `event.code` |
| `event.name` | `log.syslog.structured_data.unifi_event_name`; as a slug in `event.action` |
| `event.severity` | `event.severity` (number) |
| `unifi_sub-category` | `log.syslog.structured_data.unifi_sub_category` |
| `cnt` | `log.syslog.structured_data.cnt` |
| `device_outbound_interface` | `observer.egress.interface.name` |
| `msg` | `message` |
| `action` | `message`. In 4.14 this was a copy of `msg`; in 5.0 `event.action` holds the kind of event |
| `reason` | `event.reason` |
| `src` | `source.ip` |
| `srcip` | `source.ip`. If the event has several, `src` wins, then `UNIFIsrcClientIp`, then `UNIFIclientIp` |
| `user` | `user.name` |
| `act` | `log.syslog.structured_data.act` |
| `app` | `network.application` |
| `device_inbound_interface` | `observer.ingress.interface.name` |
| `dpt` | `destination.port` (number) |
| `dstport` | `destination.port`. `UNIFIconnectedToDevicePort` is no longer copied here: it is a switch port, not a network port |
| `dst` | `destination.ip` |
| `dstip` | `destination.ip`. `UNIFIconnectedToDeviceIp` is no longer copied here: it is not the target of a connection |
| `proto` | `network.transport` (lower case) |
| `protocol` | `network.transport` (lower case) |
| `spt` | `source.port` (number) |
| `srcport` | `source.port`. `UNIFIdevicePort` is no longer copied here: it is a switch port |
| `unifi_admin` | `user.name`, `log.syslog.structured_data.unifi_admin` |
| `system_name` | `log.syslog.structured_data.unifi_client_hostname` |
| `unifi_client_ip` | `source.ip`, `log.syslog.structured_data.unifi_client_ip` |
| `unifi_client_mac` | `source.mac`, `log.syslog.structured_data.unifi_client_mac` |
| `unifi_device_ip` | `host.ip`, `log.syslog.structured_data.unifi_device_ip` |
| `unifi_device_mac` | `host.mac`, `log.syslog.structured_data.unifi_device_mac` |
| `unifi_device_model` | `device.model.name`, `log.syslog.structured_data.unifi_device_model` |
| `unifi_device_name` | `host.name`, `log.syslog.structured_data.unifi_device_name` |
| `unifi_host` | `observer.name`, `log.syslog.structured_data.unifi_host` |
| `unifi_network_name` | `network.name`, `log.syslog.structured_data.unifi_network_name` |
| `unifi_network_vlan` | `network.vlan.id`, `log.syslog.structured_data.unifi_network_vlan` |
| `unifi_utc_time` | `event.start`, `log.syslog.structured_data.unifi_utc_time` |
| `unifi_dst_client_mac` | `destination.mac`, `log.syslog.structured_data.unifi_dst_client_mac` |
| `unifi_reference` | `event.reference`, `log.syslog.structured_data.unifi_reference` |
| `unifi_direction` | `network.direction` (inbound, outbound or internal), `log.syslog.structured_data.unifi_direction` |
| `unifi_dst_domain` | `destination.domain`, `log.syslog.structured_data.unifi_dst_domain` |
| `unifi_dst_zone` | `observer.egress.zone`, `log.syslog.structured_data.unifi_dst_zone` |
| `unifi_firewall_policy` | `rule.name`, `log.syslog.structured_data.unifi_firewall_policy` |
| `unifi_policy_name` | `rule.name`, `log.syslog.structured_data.unifi_policy_name` |
| `unifi_policy_type` | `rule.category`, `log.syslog.structured_data.unifi_policy_type` |
| `unifi_src_client_ip` | `source.ip`, `log.syslog.structured_data.unifi_src_client_ip` |
| `unifi_src_client_mac` | `source.mac`, `log.syslog.structured_data.unifi_src_client_mac` |
| `unifi_src_zone` | `observer.ingress.zone`, `log.syslog.structured_data.unifi_src_zone` |
| `unifi_total_bytes` | `network.bytes`, `log.syslog.structured_data.unifi_total_bytes` |
| `unifi_total_packets` | `network.packets`, `log.syslog.structured_data.unifi_total_packets` |
| `unifi_bytes_received` | `destination.bytes`, `log.syslog.structured_data.unifi_bytes_received` |
| `unifi_bytes_sent` | `source.bytes`, `log.syslog.structured_data.unifi_bytes_sent` |
| `unifi_ips_signature` | `rule.description`, `log.syslog.structured_data.unifi_ips_signature` |
| `unifi_ips_signature_id` | `rule.id`, `log.syslog.structured_data.unifi_ips_signature_id` |
| `unifi_packets_received` | `destination.packets`, `log.syslog.structured_data.unifi_packets_received` |
| `unifi_packets_sent` | `source.packets`, `log.syslog.structured_data.unifi_packets_sent` |
| `unifi_dns_type` | `log.syslog.structured_data.unifi_dns_type`; `event.action` is `dns_ad_block` or `dns_content_filter_block` |
| `unifi_dns_category` | `rule.category`, `log.syslog.structured_data.unifi_dns_category` |
| `unifi_dns_domain` | `dns.question.name` |
| `unifi_dns_time` | `event.start` (UTC), `log.syslog.structured_data.unifi_dns_time` |
| `unifi_dns_unix_ms` | `log.syslog.structured_data.unifi_dns_unix_ms` |
| `unifi_dhcp_message` | `event.action` (lower case), `log.syslog.structured_data.unifi_dhcp_message` |
| `unifi_dhcp_interface` | `observer.ingress.interface.name` |
| `unifi_ambiguous` | `tags`: `unifi-ambiguous` |
| `unifi_unlisted` | `tags`: `unifi-unlisted` |
| `unifi_reputation_result` | `log.syslog.structured_data.unifi_reputation_result`; `event.action` is `ip_reputation_block` for a block, else `ip_reputation_other` |
| `unifi_device_firmware` | `log.syslog.structured_data.unifi_device_firmware`. Only for Wi-Fi password failures |
| `unifi_device_process` | `process.name`, `log.syslog.structured_data.unifi_device_process`. Only for Wi-Fi password failures |

### Fields that keep their name

These 134 are only stored as `log.syslog.structured_data.<name>`.

| | | |
| --- | --- | --- |
| `unifi_category` | `unifi_risk` | `unifi_2ghz_channel` |
| `unifi_5ghz_channel` | `unifi_site` | `unifi_6ghz_channel` |
| `unifi_wifi_rssi` | `unifi_access_method` | `unifi_attempted_connection_method` |
| `unifi_attempted_connection_source` | `unifi_auth_method` | `unifi_backup_power_device` |
| `unifi_bssid` | `unifi_cellular_carrier` | `unifi_cellular_limit` |
| `unifi_cellular_sim` | `unifi_cellular_usage` | `unifi_cert_expiry_date` |
| `unifi_cert_name` | `unifi_client_alias` | `unifi_client_hostname` |
| `unifi_conflict_ip` | `unifi_conflict_list` | `unifi_connected_to_device_ip` |
| `unifi_connected_to_device_mac` | `unifi_connected_to_device_model` | `unifi_connected_to_device_name` |
| `unifi_connected_to_device_port` | `unifi_connected_to_device_version` | `unifi_copied_from_device_mac` |
| `unifi_copied_from_device_name` | `unifi_cta` | `unifi_current_channel` |
| `unifi_current_root_bridge_device_ip` | `unifi_current_root_bridge_device_mac` | `unifi_current_root_bridge_device_model` |
| `unifi_current_root_bridge_device_name` | `unifi_current_root_bridge_device_version` | `unifi_detected_by_ap_and_signal_strength` |
| `unifi_detected_by_qty` | `unifi_device_lag_ports` | `unifi_device_list` |
| `unifi_device_port` | `unifi_device_port_list` | `unifi_device_power_availability` |
| `unifi_device_power_requirement` | `unifi_device_power_usage` | `unifi_device_prior_version` |
| `unifi_device_required_power` | `unifi_device_supplied_power` | `unifi_device_update_url` |
| `unifi_device_update_version` | `unifi_device_version` | `unifi_dns_server_ip` |
| `unifi_failover_cellular_carrier` | `unifi_failover_cellular_limit` | `unifi_failover_cellular_sim` |
| `unifi_failover_cellular_usage` | `unifi_failover_wan_id` | `unifi_failover_wan_ip` |
| `unifi_failover_wan_isp` | `unifi_failover_wan_name` | `unifi_failover_wan_port` |
| `unifi_failover_wan_subnet` | `unifi_fan_id` | `unifi_last_connected_to_device_ip` |
| `unifi_last_connected_to_device_mac` | `unifi_last_connected_to_device_model` | `unifi_last_connected_to_device_name` |
| `unifi_last_connected_to_device_port` | `unifi_last_connected_to_device_version` | `unifi_last_connected_to_wifi_band` |
| `unifi_last_connected_to_wifi_channel` | `unifi_last_connected_to_wifi_channel_width` | `unifi_last_connected_to_wifi_rssi` |
| `unifi_last_successful_configuration` | `unifi_mclag_bottom_switch_ip` | `unifi_mclag_bottom_switch_mac` |
| `unifi_mclag_bottom_switch_model` | `unifi_mclag_bottom_switch_name` | `unifi_mclag_bottom_switch_ports` |
| `unifi_mclag_bottom_switch_version` | `unifi_mclag_group` | `unifi_duration` |
| `unifi_network_subnet` | `unifi_settings_changes` | `unifi_settings_entry` |
| `unifi_settings_section` | `unifi_usage_down` | `unifi_usage_up` |
| `unifi_wifi_airtime_utilization` | `unifi_wifi_band` | `unifi_wifi_channel` |
| `unifi_wifi_channel_width` | `unifi_wifi_interference` | `unifi_wifi_name` |
| `unifi_dst_client_alias` | `unifi_dst_client_hostname` | `unifi_dst_client_model` |
| `unifi_update_trigger` | `unifi_application` | `unifi_application_version` |
| `unifi_application_prior_version` | `unifi_mesh_parent_device_ip` | `unifi_mesh_parent_device_mac` |
| `unifi_mesh_parent_device_model` | `unifi_mesh_parent_device_name` | `unifi_mesh_parent_device_version` |
| `unifi_prior_mesh_parent_device_ip` | `unifi_prior_mesh_parent_device_mac` | `unifi_prior_mesh_parent_device_model` |
| `unifi_prior_mesh_parent_device_name` | `unifi_prior_mesh_parent_device_version` | `unifi_reported_duration` |
| `unifi_wan_id` | `unifi_wan_isp` | `unifi_wan_latency` |
| `unifi_wan_name` | `unifi_wan_port` | `unifi_wan_sla` |
| `unifi_wan_subnet` | `unifi_dst_region` | `unifi_flow_count` |
| `unifi_flow_id` | `unifi_link_speed` | `unifi_src_client_alias` |
| `unifi_src_client_hostname` | `unifi_src_client_model` | `unifi_vpn_name` |
| `unifi_vpn_server_address` | `unifi_vpn_subnet` | `unifi_vpn_type` |
| `unifi_flow_start_time` | `unifi_ips_session_id` | `unifi_src_region` |

### New fields

| 5.0 | Meaning |
| --- | --- |
| `event.action` | What happened, one value per event, for example `internet_down`. Most rules look only at this field |
| `event.category`, `event.type`, `event.kind`, `event.outcome` | Standard classification |
| `event.dataset` | `unifi.cef`, `unifi.dns`, `unifi.dhcp`, `unifi.reputation` or `unifi.device` |
| `event.start` | The device's own time: `UNIFIutcTime`, or the time in a DNS event. The time in the syslog header is not used, because it has no year and no time zone |
| `observer.hostname` | Host name from the syslog header, if there is one |
| `related.ip`, `related.user` | All addresses and users of the event together |
| `tags` | `unifi-other` or `unifi-other-security` on CEF events without a specific rule. `unifi-ambiguous` or `unifi-unlisted` on CEF events whose keys are not as expected, see the README |

## Rules

5.0 levels are words. This draft follows the Wazuh migration guide: 1 to 3 is informational, 4 to 6 low, 7 to
9 medium, 10 to 13 high. Levels 10, 12 and 13 therefore all become high.

5.0 rules have no numbers you can choose. The file name is used here; Wazuh gives each rule a UUID when it
is created.

| 4.14 rule | Level | 5.0 rule | Level | Remarks |
| --- | --- | --- | --- | --- |
| 100010 | 2 | none | | No rule. The event is stored; 4.14 shows no alert below level 3 by default either |
| 100100 | 13 | `intrusion-high-risk` | high |  |
| 100101 | 10 | `intrusion` | high |  |
| 100102 | 10 | `honeypot-triggered` | high |  |
| 100103 | 5 | `firewall-event` | low | Only Firewall events with another name than "Blocked by Firewall". 4.14 gives this rule to blocked connections too when they carry `UNIFIsubCategory`; 5.0 gives them all to `blocked-by-firewall` |
| 100104 | 7 | `security-other` | medium | Severity below 7 only |
| 100105 | 12 | `threat-detected` | high |  |
| 100106 | 10 | `wifi-impersonation` | high |  |
| 100107 | 5 | `blocked-by-firewall` | low | All blocked connections, with or without `UNIFIsubCategory` |
| 100108 | 5 | `new-wifi-client` | low |  |
| 100109 | 12 | `threat-detected-internal` | high |  |
| 100110 | 2 | none | | No rule, stored as an event |
| 100111 | 2 | none | | No rule. Find ad blocking with `event.action: dns_ad_block` |
| 100112 | 3 | `dns-content-filter-block` | informational |  |
| 100113 | 8 | none | | **No equivalent.** It counts 30 blocked lookups from one client in 10 minutes. See "Counting rules" |
| 100116 | 2 | `ip-reputation-block` | informational | 4.14 shows no alert for these by default. An internet connection sees many a day; switch the rule off if that is too much, the events stay |
| 100208 | 7 | `ambiguous-event` | medium | `unifi_settings_section` is empty in such events, so `firewall-config-changed` cannot fire |
| 100200 | 5 | `admin-access` | low |  |
| 100201 | 5 | `config-modified` | low |  |
| 100202 | 5 | `config-created` | low |  |
| 100203 | 5 | `config-removed` | low |  |
| 100204 | 7 | `firewall-config-changed` | medium |  |
| 100205 | 5 | `vpn-connected` | low |  |
| 100206 | 3 | `vpn-disconnected` | informational |  |
| 100300 | 8 | `wan-failover` | medium |  |
| 100301 | 10 | `device-offline` | high |  |
| 100302 | 5 | `device-updated` | low |  |
| 100303 | 5 | `application-updated` | low |  |
| 100304 | 10 | `ap-meshed` | high |  |
| 100305 | 12 | `multiple-devices-offline` | high |  |
| 100306 | 5 | `multiple-devices-reconnected` | low |  |
| 100307 | 5 | `ap-stopped-mesh` | low |  |
| 100310 | 12 | `internet-down` | high |  |
| 100311 | 12 | `multiple-internet-disconnections` | high |  |
| 100312 | 7 | `temporary-internet-disconnection` | medium |  |
| 100313 | 5 | `internet-restored` | low |  |
| 100314 | 5 | `high-latency` | low |  |
| 100315 | 5 | `packet-loss` | low |  |
| 100320 | 5 | `device-adopted` | low |  |
| 100321 | 5 | `device-ready-for-adoption` | low |  |
| 100322 | 3 | `device-reconnected` | informational |  |
| 100330 | 0 | none | | No rule, but the events are now stored |
| 100331 | 2 | none | | No rule. Find leases with `event.action: dhcpack` |
| 100332 | 0 | none | | **Not decoded.** These lines are gateway noise that 4.14 decodes only to keep it silent. In 5.0 a decoded line is a stored line |
| 100333 | 0 | none | | **Not decoded**, for the same reason |
| 100334 | 0 | none | | **Not needed.** It undoes a clash with a built-in 4.14 decoder |
| 100335 | 5 | `wifi-password-mismatch` | low |  |
| 100336 | 8 | none | | **No equivalent.** It counts 8 password failures in 2 minutes. See "Counting rules" |
| 100337, 100338 | 0 | none | | **Not decoded.** Empty error lines that come with each reputation block |
| 100390 | 12 | `severity-high` | high | Only events without a specific rule |
| 100391 | 10 | `severity-elevated` | high | Only events without a specific rule |
| 100392 | 5 | `severity-moderate` | low | Only events without a specific rule |
| 100115 | 3 | `ambiguous-event` | medium | The event holds a name that looks like further log fields. Comes in addition to the rule for the event itself |

### One event, one finding (with one exception)

In 4.14 rules form a tree and only the last match gives an alert. In 5.0 every rule looks at every event on its
own, and each match gives a finding. "Threat Detected" from an internal client would match four translated
rules at once.

So the decision moved into the decoder. `decoders/unifi-cef.yml` has a list of classes, most specific first. The
first one that fits sets `event.action`. Each rule asks for its own `event.action`, so two rules can never match
the same event. Events that fit no class get a tag instead, and only the four fallback rules
(`security-other` and `severity-*`) look at that tag. Their severity ranges do not overlap.

The exception is `ambiguous-event`. It reports that an event contains a name made to look like log fields, so it must
not depend on what else the event is, and must not hide it. Such an event gives that finding and its usual one.

What this changes:

- **A specific rule always wins over severity.** In 4.14 a "Device Offline" event of severity 9 gives rule
  100390. In 5.0 it gives `device-offline`.
- **Switching a specific rule off silences the event.** It does not fall back to `security-other` or `severity-*`.
- **Adding your own rule for a class that already has one gives two findings.** Switch the original off.
- **Changing what a rule matches usually means changing the decoder**, because the decision is made there.

### Counting rules

A 5.0 rule sees one event. It cannot count, so 100113 and 100336 have no equivalent rule. The single events
still give findings (`dns-content-filter-block`, `wifi-password-mismatch`).

The indexer's Alerting plugin can count instead. A monitor that runs on a schedule and groups by a field comes
close. This has not been tried:

| Replaces | Index | Condition | Group by | Trigger |
| --- | --- | --- | --- | --- |
| 100113 | `wazuh-events-v5-network-activity*` | `event.action` is `dns_content_filter_block`, last 10 minutes | `source.ip` | 30 or more |
| 100336 | `wazuh-events-v5-network-activity*` | `event.action` is `wifi_password_mismatch`, last 2 minutes | none | 8 or more |

A monitor runs every minute at best and gives an alert in the Alerting plugin, not a finding.
