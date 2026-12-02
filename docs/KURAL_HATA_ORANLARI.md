# Kural bazında hata oranları — herkese açık veriler

`benchmarks/rule_error_rates.py` çıktısıdır; yeniden üretmek için oradaki komutu çalıştırın. Veriler [TESPIT_ORANI.md](TESPIT_ORANI.md) ile aynıdır: 571 etiketli saldırı kaydı (iki herkese açık EVTX korpusu) ve dört temiz Windows sistemi (NextronSystems evtx-baseline, 3,2 milyon olay).

Sütunlar:

- **Saldırı kaydı**: kuralın bulgu ürettiği saldırı kaydı sayısı.
- **Etiketle uyum**: bunlardan kuralın, kaydın etiketlendiği ATT&CK taktiğini verdiği kayıtlar. Korpus her kayda tek taktik yazar; kural aynı kayıttaki başka bir adımı doğru yakalayıp başka taktik verebilir. Bu yüzden bu oran kesinliğin (precision) **alt sınırıdır**, kendisi değildir.
- **Temiz sistemde yanlış alarm**: dört temiz sistemde üretilen bulgu sayısı (ve kaç sistemde). Burada saldırı olmadığı için her bulgu kesin yanlış alarmdır.

| Kural | En yüksek önem | Saldırı kaydı | Etiketle uyum | Temiz sistemde yanlış alarm |
| --- | --- | ---: | ---: | ---: |
| `commands.detect_command_patterns` | HIGH | 108 | 69 (%64) | 0 |
| `rules.detect_log_clearing` | HIGH | 61 | 9 (%15) | 1 (1 sistem) |
| `tools.detect_attack_tools` | HIGH | 37 | 29 (%78) | 3 (2 sistem) |
| `privesc.detect_unusual_parent_shell` | HIGH | 25 | 14 (%56) | 0 |
| `process.detect_credential_dumping` | HIGH | 17 | 10 (%59) | 0 |
| `behavior.detect_remote_control_pipe` | MEDIUM | 15 | 7 (%47) | 0 |
| `commands.detect_sql_server_abuse` | HIGH | 15 | 13 (%87) | 0 |
| `privesc.detect_uac_bypass_registry` | HIGH | 14 | 14 (%100) | 0 |
| `winevents.detect_host_and_account_context` | MEDIUM | 14 | 5 (%36) | 0 |
| `rules.detect_service_installation` | MEDIUM | 14 | 7 (%50) | 2 (2 sistem) |
| `privesc.detect_dll_hijack` | MEDIUM | 13 | 11 (%85) | 0 |
| `privesc.detect_uac_bypass_process` | HIGH | 13 | 13 (%100) | 0 |
| `commands.detect_password_guessing_extra` | MEDIUM | 11 | 11 (%100) | 0 |
| `sysmon.detect_weakened_settings` | MEDIUM | 11 | 8 (%73) | 0 |
| `sysmon.detect_autostart_registry` | MEDIUM | 10 | 4 (%40) | 1 (1 sistem) |
| `adobjects.detect_account_flag_weakened` | MEDIUM | 9 | 9 (%100) | 0 |
| `adobjects.detect_ad_object_acl_change` | MEDIUM | 9 | 4 (%44) | 0 |
| `process.detect_lolbin_abuse` | MEDIUM | 9 | 0 (%0) | 0 |
| `sysmon.detect_remote_thread` | HIGH | 9 | 6 (%67) | 0 |
| `adobjects.detect_password_policy_read` | LOW | 8 | 4 (%50) | 0 |
| `process.detect_remote_execution` | MEDIUM | 8 | 0 (%0) | 0 |
| `rules.detect_scheduled_task` | MEDIUM | 8 | 0 (%0) | 0 |
| `sigma: Signed Windows Binary Opened a Network Connection [Sigma]` | MEDIUM | 8 | 0 (%0) | 1 (1 sistem) |
| `behavior.detect_dropped_exec_by_script` | MEDIUM | 7 | 2 (%29) | 0 |
| `privesc.detect_named_pipe_impersonation` | HIGH | 7 | 5 (%71) | 0 |
| `rules.detect_privileged_group_add` | MEDIUM | 7 | 6 (%86) | 0 |
| `sigma: Service Binary Written via ADMIN$ Share (PsExec-style) [Sigma]` | MEDIUM | 6 | 4 (%67) | 0 |
| `sysmon.detect_service_imagepath` | MEDIUM | 6 | 1 (%17) | 0 |
| `adobjects.detect_rogue_dc` | MEDIUM | 5 | 2 (%40) | 0 |
| `winevents.detect_bits_job_abuse` | MEDIUM | 5 | 3 (%60) | 0 |
| `adobjects.detect_ad_acl_change` | HIGH | 4 | 2 (%50) | 0 |
| `adobjects.detect_ad_delegation_write` | MEDIUM | 4 | 4 (%100) | 0 |
| `adobjects.detect_user_set_computer_spn` | LOW | 4 | 3 (%75) | 0 |
| `behavior.detect_elevated_com_child` | HIGH | 4 | 3 (%75) | 0 |
| `behavior.detect_wmi_subscription_sysmon` | MEDIUM | 4 | 0 (%0) | 0 |
| `ransomware.detect_recovery_inhibition` | HIGH | 4 | 3 (%75) | 0 |
| `sysmon.detect_lsass_handle_request` | HIGH | 4 | 4 (%100) | 0 |
| `winevents.detect_file_share_change` | MEDIUM | 4 | 4 (%100) | 1 (1 sistem) |
| `adobjects.detect_account_rename_spoof` | HIGH | 3 | 2 (%67) | 0 |
| `adobjects.detect_admin_like_rename` | MEDIUM | 3 | 2 (%67) | 0 |
| `adobjects.detect_fake_computer_account` | MEDIUM | 3 | 3 (%100) | 0 |
| `adobjects.detect_kerberos_name_spoof` | HIGH | 3 | 2 (%67) | 0 |
| `behavior.detect_rundll32_user_dll` | MEDIUM | 3 | 0 (%0) | 0 |
| `behavior.detect_script_host_shell_port` | MEDIUM | 3 | 0 (%0) | 0 |
| `commands.detect_asrep_roasting` | MEDIUM | 3 | 3 (%100) | 0 |
| `rules.detect_account_creation_and_group_add` | LOW | 3 | 3 (%100) | 0 |
| `rules.detect_brute_force` | MEDIUM | 3 | 3 (%100) | 0 |
| `rules.detect_suspicious_powershell` | HIGH | 3 | 1 (%33) | 0 |
| `sigma: Executable or Script Dropped in a Startup Folder [Sigma]` | MEDIUM | 3 | 0 (%0) | 0 |
| `sigma: Logon with Explicit Credentials to Another Host [Sigma]` | LOW | 3 | 2 (%67) | 0 |
| `sysmon.detect_lsass_dump_file` | HIGH | 3 | 3 (%100) | 0 |
| `sysmon.detect_sam_tampering` | HIGH | 3 | 3 (%100) | 0 |
| `winevents.detect_autostart_hijack_extra` | MEDIUM | 3 | 3 (%100) | 0 |
| `winevents.detect_dns_server_tampering` | MEDIUM | 3 | 3 (%100) | 0 |
| `winevents.detect_openssh_server` | LOW | 3 | 3 (%100) | 0 |
| `winevents.detect_rdp_tunnel` | MEDIUM | 3 | 3 (%100) | 0 |
| `winevents.detect_wsl_enabled` | LOW | 3 | 3 (%100) | 0 |
| `adobjects.detect_anonymous_domain_logon` | LOW | 2 | 1 (%50) | 0 |
| `adobjects.detect_dcsync_request` | HIGH | 2 | 2 (%100) | 0 |
| `adobjects.detect_quota_machine_account` | MEDIUM | 2 | 1 (%50) | 0 |
| `adobjects.detect_remote_admin_group_enum` | LOW | 2 | 2 (%100) | 0 |
| `adobjects.detect_samr_enumeration` | LOW | 2 | 1 (%50) | 0 |
| `adobjects.detect_sid_history` | HIGH | 2 | 2 (%100) | 0 |
| `behavior.detect_bulk_admin_share_access` | MEDIUM | 2 | 1 (%50) | 0 |
| `behavior.detect_cmstp_profile` | MEDIUM | 2 | 1 (%50) | 0 |
| `behavior.detect_loopback_rdp` | HIGH | 2 | 2 (%100) | 0 |
| `privesc.detect_spooler_driver_abuse` | MEDIUM | 2 | 2 (%100) | 0 |
| `rules.detect_defender` | HIGH | 2 | 0 (%0) | 0 |
| `sigma: Local User Account Created [Sigma]` | MEDIUM | 2 | 1 (%50) | 0 |
| `sysmon.detect_com_hijack` | MEDIUM | 2 | 0 (%0) | 0 |
| `sysmon.detect_dsrm_password_change` | MEDIUM | 2 | 0 (%0) | 0 |
| `sysmon.detect_lsass_extension` | HIGH | 2 | 0 (%0) | 0 |
| `sysmon.detect_lsass_writes_log` | HIGH | 2 | 2 (%100) | 0 |
| `winevents.detect_certificate_abuse` | MEDIUM | 2 | 2 (%100) | 0 |
| `winevents.detect_dns_plugin_dll` | HIGH | 2 | 0 (%0) | 0 |
| `winevents.detect_firewall_opened` | MEDIUM | 2 | 2 (%100) | 0 |
| `winevents.detect_firewall_rule_by_script` | LOW | 2 | 2 (%100) | 0 |
| `winevents.detect_local_account_lookup` | LOW | 2 | 2 (%100) | 0 |
| `winevents.detect_ntds_copy` | MEDIUM | 2 | 2 (%100) | 0 |
| `winevents.detect_rdp_burst` | LOW | 2 | 1 (%50) | 0 |
| `winevents.detect_sql_single_user` | MEDIUM | 2 | 2 (%100) | 0 |
| `winevents.detect_txf_transaction` | MEDIUM | 2 | 1 (%50) | 0 |
| `winevents.detect_vulnerable_driver` | MEDIUM | 2 | 1 (%50) | 0 |
| `adobjects.detect_directory_object_sweep` | LOW | 1 | 1 (%100) | 0 |
| `adobjects.detect_domain_trust_added` | MEDIUM | 1 | 1 (%100) | 0 |
| `adobjects.detect_extended_right_edit` | MEDIUM | 1 | 1 (%100) | 0 |
| `adobjects.detect_forged_ticket_realm` | MEDIUM | 1 | 1 (%100) | 0 |
| `adobjects.detect_guest_enabled` | MEDIUM | 1 | 1 (%100) | 0 |
| `adobjects.detect_insecure_boot_config` | MEDIUM | 1 | 1 (%100) | 0 |
| `adobjects.detect_sensitive_right_granted` | MEDIUM | 1 | 1 (%100) | 0 |
| `adobjects.detect_tgs_host_sweep` | LOW | 1 | 1 (%100) | 0 |
| `behavior.detect_injected_code_access` | MEDIUM | 1 | 1 (%100) | 0 |
| `behavior.detect_shadow_copy_execution` | HIGH | 1 | 0 (%0) | 0 |
| `privesc.detect_accessibility_replaced` | HIGH | 1 | 1 (%100) | 0 |
| `process.detect_office_child_process` | HIGH | 1 | 0 (%0) | 0 |
| `sigma: Kerberos Service Ticket Requested with RC4 (Kerberoasting) [Sigma]` | MEDIUM | 1 | 1 (%100) | 0 |
| `sigma: Local or Domain Account Created with net user /add [Sigma]` | MEDIUM | 1 | 1 (%100) | 0 |
| `sigma: System Audit Policy Changed [Sigma]` | MEDIUM | 1 | 1 (%100) | 0 |
| `sysmon.detect_lsa_package_added` | HIGH | 1 | 0 (%0) | 0 |
| `sysmon.detect_wdigest_enabled` | HIGH | 1 | 1 (%100) | 0 |
| `winevents.detect_dcom_remote_launch` | MEDIUM | 1 | 1 (%100) | 0 |
| `winevents.detect_defender_config_weakened` | MEDIUM | 1 | 1 (%100) | 0 |
| `winevents.detect_lsass_silent_exit` | HIGH | 1 | 1 (%100) | 0 |
| `winevents.detect_proxy_set` | LOW | 1 | 1 (%100) | 0 |
| `winevents.detect_rdp_auth_sweep` | MEDIUM | 1 | 0 (%0) | 0 |
| `winevents.detect_sql_blocked_feature` | MEDIUM | 1 | 0 (%0) | 0 |
| `winevents.detect_sysmon_unloaded` | MEDIUM | 1 | 1 (%100) | 0 |
| `winevents.detect_time_change_by_shell` | MEDIUM | 1 | 1 (%100) | 0 |
| `winevents.detect_winrm_session` | LOW | 1 | 1 (%100) | 0 |
| `rules.detect_off_hours_logon` | MEDIUM | 1 | 0 (%0) | 2 (2 sistem) |

## Okuma notları

- `rules.detect_log_clearing` düşük uyum oranıyla (%15) en çok tetiklenen kurallardan biridir: korpus yazarları birçok kaydı almadan önce günlükleri temizlemiş, bu yüzden 1102 / 104 olayı başka taktiklerin kayıtlarında da bulunuyor. Kural bu olayları doğru yakalıyor; etiket başka taktiği gösteriyor.
- `commands.detect_command_patterns`, `tools.detect_attack_tools` ve `privesc.detect_unusual_parent_shell` birçok kayıtta tetiklenir çünkü aynı komut satırı birden fazla tekniğin kanıtıdır; uyum oranları buna göre okunmalı.
- Temiz sistemlerdeki 11 yanlış alarmdan tek YÜKSEK olan, sistemi hazırlayan kişinin gerçekten temizlediği bir olay günlüğüdür (1102). Diğerleri bilinçli olarak LOW / MEDIUM bağlam bulgularıdır (mesai dışı oturum, servis kurulumu, yeni paylaşım, dual-use araç).
- Bir kuralın burada hiç tetiklenmemesi onun çalışmadığı anlamına gelmez: korpuslar yalnızca Windows olay günlüğü içerir. $MFT, Prefetch, bulut, güvenlik duvarı, Linux ve macOS kuralları kendi birim testleriyle sınanır.

**Bu verilerle sınanmamış kurallar (58)** — iki veri kümesinde de hiç bulgu üretmediler. Çoğu bu verilerde bulunmayan kaynakları okur (bulut, güvenlik duvarı, Linux, $MFT, Prefetch …) ve kendi birim testleriyle sınanır; buradaki sayılar onlar için bir şey söylemez:

`activity.detect_admin_share_browsing`, `activity.detect_ip_payload_download`, `activity.detect_risky_download`, `behavior.detect_evidence_file_deletion`, `cloud.detect_aws_console_attacks`, `cloud.detect_aws_control_plane`, `cloud.detect_azure_control_plane`, `cloud.detect_gws_account_events`, `cloud.detect_gws_login_attacks`, `correlation.detect_execution_evidence`, `edr.detect_edr_alerts`, `enterprise.detect_db_credential_attacks`, `enterprise.detect_db_dangerous_config`, `enterprise.detect_network_ips_alerts`, `enterprise.detect_proxy_egress`, `entra.detect_entra_country_hop`, `entra.detect_entra_legacy_auth`, `entra.detect_entra_mfa_fatigue`, `entra.detect_entra_password_spray`, `hayabusa.detect_hayabusa_alerts`, `linux_exec.detect_linux_command_patterns`, `m365.detect_m365_inbox_rules`, `m365.detect_m365_mailbox_forwarding`, `m365.detect_m365_mfa_change`, `m365.detect_m365_oauth_consent`, `m365.detect_m365_password_spray`, `network.detect_firewall_admin_attacks`, `network.detect_vpn_country_hop`, `network.detect_vpn_credential_attacks`, `nsm.detect_dns_tunneling`, `nsm.detect_large_outbound`, `nsm.detect_ot_commands`, `nsm.detect_zeek_notices`, `process.detect_discovery_burst`, `ransomware.detect_mass_encryption`, `registry.detect_registry_autoruns`, `registry.detect_registry_weakened_security`, `rules.detect_distributed_brute_force`, `rules.detect_mft_ads`, `rules.detect_mft_masquerade_extension`, `rules.detect_mft_suspicious_executable`, `rules.detect_mft_system_masquerade`, `rules.detect_mft_timestomp`, `rules.detect_password_spray`, `rules.detect_rdp_logon`, `srum.detect_srum_exfiltration`, `sysmon.detect_defender_disabled_registry`, `tools.detect_recycle_bin_cleanup`, `unix.detect_linux_privileged_accounts`, `unix.detect_screen_sharing_attacks`, `unix.detect_ssh_credential_attacks`, `unix.detect_ssh_root_login`, `unix.detect_web_attacks`, `unix.detect_web_scanners`, `unix.detect_web_shells`, `winevents.detect_defender_service_disabled`, `winevents.detect_eventlog_service_down`, `winevents.detect_unknown_security_package`
