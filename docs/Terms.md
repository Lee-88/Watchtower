# Watchtower 1.5 · Terms and safety notes

## Licence and scope

The [MIT licence](../LICENSE) covers Watchtower’s original desktop and monitoring code, browser add-on, scripts, tests and documentation. It allows personal and commercial use, modification and redistribution. Include the copyright and permission notice in all copies or substantial portions. This guide explains safe use and does not add restrictions to the MIT licence.

The licence does not grant rights to third-party materials, the banner, logo or project branding. It does not imply endorsement of a modified build. Check the applicable notices before redistributing any components or downloaded data.

## Authorised use and privacy

Use Watchtower only on systems, accounts and browser profiles you have permission to monitor or change. Obtain any required consent before monitoring another person’s activity. Take particular care with shared computers, workplace devices and screens visible to others.

Local records and exports may reveal account names, network addresses, file paths and browsing activity. Watchtower does not encrypt its history database. Restrict access to the Windows account and review reports and screenshots before sharing them. See the [user guide](User-guide.md) and [cookie data handling](Cookies.md#data-handling).

## Monitoring limits

Watchtower provides diagnostic information. It may miss activity, misclassify events or display incomplete or outdated information. A quiet dashboard cannot establish that a computer or drive is safe. Check original records before acting on alerts. Keep your security software, operating system and independent backups up to date. Do not rely on Watchtower as your only means of protection, recovery or incident response.

## System access, diagnostics and alerts

- **Network and security.** Connection direction, application identity, remote access and port activity are inferred from available Windows records. A match cannot identify the person or tool responsible. Confirm findings before changing firewall rules, trusting an address or taking action against someone.
- **File and activity monitoring.** Audit settings can increase event volume. Transfer records, folder activity and optional keyboard activity counts can reveal personal behaviour. Limit monitoring to what you need. Review who can view the dashboard, exports and backups.
- **Hardware.** Windows error reports cannot predict every failure or prove which component failed. Preserve important data before repair or diagnostic work. Consult the manufacturer or a recovery specialist when data is at risk.
- **Permissions and continuity.** Use a standard Windows account for routine monitoring. Review elevated actions and browser permissions carefully. Sleep, restarts, upgrades, resource limits, disabled sensors and retention settings can create gaps. The activity history retention period does not automatically erase exports, browser data, Windows logs or separate settings and caches.
- **Maintenance.** Keep a trusted copy of your installer and backups. Verify package digests and review updates before installing them. There is no guaranteed response time, ongoing support commitment or guaranteed update schedule.

## Cookie removal

Cookie classifications estimate possible privacy impact. A cookie can serve several purposes. Watchtower cannot confirm whether a company honours a privacy choice. Removing even one cookie can end a session, empty a basket or reset a saved preference, including an advertising opt-out.

Removal is permanent. Confirm the browser, profile and selected records. Saved removal changes the browser database directly. Keep the browser closed when instructed and back up important profile data first. A browser update, interruption or incompatible database may lead to failed removal or lost data. Live removals can partially succeed. Check the result before retrying. Sites can set cookies again.

## Third-party services

Optional updates and lookups contact external services. Their data, availability and terms can change. Requests disclose normal connection information to the provider. Registry lookups also send the selected public IP address, and vulnerability queries may send a selected CVE identifier. See [maintenance and external services](Maintenance.md) for the [Spamhaus DROP terms](https://www.spamhaus.org/blocklists/drop-fair-use-policy/) and other sources. The [Disconnect tracking protection list](https://github.com/disconnectme/disconnect-tracking-protection) is a separate optional download subject to [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). Commercial use requires appropriate permission from Disconnect. See the [third-party notices](../THIRD-PARTY.txt) and the notices in the Windows package.

## Warranty and liability

Watchtower is provided as is. The authors and contributors make no promise of uninterrupted service, error-free operation, complete detection, compatibility with every browser or prevention of data loss. The [MIT licence](../LICENSE) sets out the warranty disclaimer and liability exclusions for the software. These apply only where the law permits.

Nothing here limits mandatory consumer rights or excludes liability that cannot legally be excluded, including for fraud, fraudulent misrepresentation or death or personal injury caused by negligence. Applicable law determines which limits apply.
