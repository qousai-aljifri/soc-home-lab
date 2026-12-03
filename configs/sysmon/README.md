# Sysmon configuration

- Base configuration: [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) (`sysmonconfig-export.xml`), installed on DC01, WS01 and WS02 with `Sysmon64.exe -accepteula -i sysmonconfig.xml`.
- Lab addition (Scenario 4): a `ProcessAccess` rule group targeting `lsass.exe`:

```xml
<RuleGroup name="LSASS-Access" groupRelation="or">
  <ProcessAccess onmatch="include">
    <TargetImage condition="image">lsass.exe</TargetImage>
  </ProcessAccess>
</RuleGroup>
```

Event 10 never fired in this environment (the ProcessAccess callback did not engage; a full Sysmon reinstall is the recommended fix). LSASS dumping was detected by command line instead (Wazuh rule 100404). See [Scenario 4](../../scenarios/04-credentials-in-files-and-lsass-dumping.md).
