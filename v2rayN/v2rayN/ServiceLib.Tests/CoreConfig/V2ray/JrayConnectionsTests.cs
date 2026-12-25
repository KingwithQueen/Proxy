using ServiceLib.ViewModels;

namespace ServiceLib.Tests.CoreConfig.V2ray;

public class JrayConnectionsTests
{
    [Test]
    public async Task GenerateClientConfigContent_JrayWithStatsDisabled_ShouldStillConfigureMetricsListen()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Jray);
        config.GuiItem.EnableStatistics = false;
        config.GuiItem.DisplayRealTimeSpeed = false;
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = new ProfileItem
        {
            IndexId = "n-jray-conn",
            ConfigType = EConfigType.VLESS,
            CoreType = ECoreType.Jray,
            Remarks = "jray-node",
            Address = "example.com",
            Port = 443,
            Password = "11111111-1111-1111-1111-111111111111",
            StreamSecurity = Global.StreamSecurity,
        };

        var jrayContext = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Jray);
        var jrayResult = new CoreConfigV2rayService(jrayContext).GenerateClientConfigContent();
        await jrayResult.Success.Should().BeTrue().Because($"ret msg: {jrayResult.Msg}");

        var jrayCfg = JsonUtils.Deserialize<V2rayConfig>(jrayResult.Data!.ToString());
        await jrayCfg!.metrics.Should().NotBeNull();
        await jrayCfg.metrics!.listen.Should().BeEqualTo($"{Global.Loopback}:{AppManager.Instance.StatePort}");
        await jrayCfg.stats.Should().BeNull();

        var xrayContext = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray);
        var xrayResult = new CoreConfigV2rayService(xrayContext).GenerateClientConfigContent();
        await xrayResult.Success.Should().BeTrue();

        var xrayCfg = JsonUtils.Deserialize<V2rayConfig>(xrayResult.Data!.ToString());
        await xrayCfg!.metrics.Should().BeNull();
    }

    [Test]
    public async Task GetConnectionsApiBaseUrl_ShouldSwitchBetweenStatePortAndStatePort2()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Jray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var originalCore = AppManager.Instance.RunningCoreType;
        try
        {
            AppManager.Instance.RunningCoreType = ECoreType.Jray;
            await ClashApiManager.GetConnectionsApiBaseUrl()
                .Should()
                .BeEqualTo($"{Global.HttpProtocol}{Global.Loopback}:{AppManager.Instance.StatePort}");

            AppManager.Instance.RunningCoreType = ECoreType.sing_box;
            await ClashApiManager.GetConnectionsApiBaseUrl()
                .Should()
                .BeEqualTo($"{Global.HttpProtocol}{Global.Loopback}:{AppManager.Instance.StatePort2}");
        }
        finally
        {
            AppManager.Instance.RunningCoreType = originalCore;
        }
    }

    [Test]
    public async Task RefreshConnections_ShouldRenderJrayConnectionsAndFilterCaseInsensitively()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Jray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var payload = JsonUtils.Deserialize<ClashConnections>("""
        {
          "downloadTotal": 4096,
          "uploadTotal": 1024,
          "connections": [
            {
              "id": "1",
              "metadata": {
                "network": "tcp",
                "type": "socks",
                "sourceIP": "127.0.0.1",
                "destinationIP": "",
                "sourcePort": "52001",
                "destinationPort": "443",
                "host": "GitHub.com",
                "process": "chrome",
                "processPath": "C:/Program Files/Google/Chrome/chrome.exe",
                "sniffHost": "github.com"
              },
              "upload": 0,
              "download": 0,
              "start": "2026-12-25T10:00:00Z",
              "chains": ["proxy"],
              "rule": "domain:geosite:geolocation-!cn",
              "rulePayload": ""
            },
            {
              "id": "2",
              "metadata": {
                "network": "tcp",
                "type": "tun",
                "sourceIP": "172.19.0.1",
                "destinationIP": "142.250.72.78",
                "sourcePort": "52002",
                "destinationPort": "443",
                "host": "",
                "process": "curl",
                "processPath": "/usr/bin/curl",
                "sniffHost": "www.google.com"
              },
              "upload": 0,
              "download": 0,
              "start": "2026-12-25T10:00:05Z",
              "chains": ["direct"],
              "rule": "final",
              "rulePayload": ""
            }
          ]
        }
        """);

        await payload.Should().NotBeNull();
        var vm = new ClashConnectionsViewModel();
        await vm.RefreshConnections(payload!.connections);

        await vm.ConnectionItems.Count.Should().BeEqualTo(2);
        await vm.ConnectionItems[0].Host.Should().BeEqualTo("GitHub.com:443");
        await vm.ConnectionItems[0].Chain.Should().BeEqualTo("domain:geosite:geolocation-!cn , proxy");
        await vm.ConnectionItems[0].ProcessPath.Should().BeEqualTo("C:/Program Files/Google/Chrome/chrome.exe");

        await vm.ConnectionItems[1].Host.Should().BeEqualTo("142.250.72.78:443 (www.google.com)");
        await vm.ConnectionItems[1].Chain.Should().BeEqualTo("final , direct");

        vm.HostFilter = "GOOGLE";
        await vm.RefreshConnections(payload.connections);
        await vm.ConnectionItems.Count.Should().BeEqualTo(1);
        await vm.ConnectionItems[0].Id.Should().BeEqualTo("2");
    }
}
