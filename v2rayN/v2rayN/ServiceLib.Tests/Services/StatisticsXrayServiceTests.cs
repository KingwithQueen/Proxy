using ServiceLib.Tests.CoreConfig;

namespace ServiceLib.Tests.Services;

public class StatisticsXrayServiceTests
{
    [Test]
    public async Task ClassifyOutboundTag_ShouldDistinguishMainProxyRoutingNodeDirectAndIgnoredTags()
    {
        await AssertTag("proxy", OutboundStatsKind.MainProxy, null);
        await AssertTag("proxy-1-NodeA", OutboundStatsKind.MainProxy, null);
        await AssertTag("proxy-2-my-proxy-node", OutboundStatsKind.MainProxy, null);
        await AssertTag("proxy-clone-1", OutboundStatsKind.MainProxy, null);

        await AssertTag("5412345678901234567-proxy-USA-Pro1197", OutboundStatsKind.NodeProxy, "5412345678901234567");
        await AssertTag("-5412345678901234567-proxy-USA-Pro1197", OutboundStatsKind.NodeProxy, "-5412345678901234567");
        await AssertTag("99999-proxy-US-Group-1-US-1", OutboundStatsKind.NodeProxy, "99999");
        await AssertTag("54123-proxy-my-proxy-node", OutboundStatsKind.NodeProxy, "54123");
        await AssertTag("54123-proxy-", OutboundStatsKind.NodeProxy, "54123");
        await AssertTag("proxy1-proxy-USA", OutboundStatsKind.NodeProxy, "proxy1");

        await AssertTag("direct", OutboundStatsKind.Direct, null);

        await AssertTag("block", OutboundStatsKind.Ignore, null);
        await AssertTag("dns", OutboundStatsKind.Ignore, null);
        await AssertTag("direct-dns", OutboundStatsKind.Ignore, null);
        await AssertTag("chain-proxy-1-Hop", OutboundStatsKind.Ignore, null);
        await AssertTag("chain-54123-proxy-USA-Pro1197-1-Hop", OutboundStatsKind.Ignore, null);
        await AssertTag("fragment-proxy", OutboundStatsKind.Ignore, null);
        await AssertTag("metrics_out", OutboundStatsKind.Ignore, null);
        await AssertTag("", OutboundStatsKind.Ignore, null);
    }

    private static async Task AssertTag(string tag, OutboundStatsKind expectedKind, string? expectedNodeId)
    {
        var kind = StatisticsXrayService.ClassifyOutboundTag(tag, out var nodeId);
        await kind.Should().BeEqualTo(expectedKind);
        await nodeId.Should().BeEqualTo(expectedNodeId);
    }

    [Test]
    public async Task ParseOutput_RoutingNodeOutbound_ShouldIncludeInProxySpeedAndSeparateNodeDelta()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Jray);
        var service = new StatisticsXrayService(config, _ => Task.CompletedTask, autoStart: false);

        var tick1Json = """
        {
          "stats": {
            "outbound": {
              "proxy": { "uplink": 2048, "downlink": 4096 },
              "5412345678901234567-proxy-USA-Pro1197": { "uplink": 10240, "downlink": 51200 },
              "chain-5412345678901234567-proxy-USA-Pro1197-1-Relay": { "uplink": 10240, "downlink": 51200 },
              "direct": { "uplink": 1024, "downlink": 3072 },
              "block": { "uplink": 99999, "downlink": 99999 }
            }
          }
        }
        """;

        var tick1 = service.ParseOutput(tick1Json);
        await tick1.Should().NotBeNull();
        await tick1!.ProxyUp.Should().BeEqualTo(12);
        await tick1.ProxyDown.Should().BeEqualTo(54);
        await tick1.DirectUp.Should().BeEqualTo(1);
        await tick1.DirectDown.Should().BeEqualTo(3);
        await tick1.NodeTrafficDeltas.Should().NotBeNull();
        await tick1.NodeTrafficDeltas!.Count.Should().BeEqualTo(2);

        var mainDelta1 = tick1.NodeTrafficDeltas.First(d => d.IndexId == string.Empty);
        await mainDelta1.Up.Should().BeEqualTo(2);
        await mainDelta1.Down.Should().BeEqualTo(4);

        var usaDelta1 = tick1.NodeTrafficDeltas.First(d => d.IndexId == "5412345678901234567");
        await usaDelta1.Up.Should().BeEqualTo(10);
        await usaDelta1.Down.Should().BeEqualTo(50);

        var tick2Json = """
        {
          "stats": {
            "outbound": {
              "proxy": { "uplink": 2048, "downlink": 4096 },
              "5412345678901234567-proxy-USA-Pro1197": { "uplink": 15360, "downlink": 71680 },
              "chain-5412345678901234567-proxy-USA-Pro1197-1-Relay": { "uplink": 15360, "downlink": 71680 },
              "direct": { "uplink": 1024, "downlink": 3072 }
            }
          }
        }
        """;

        var tick2 = service.ParseOutput(tick2Json);
        await tick2.Should().NotBeNull();
        await tick2!.ProxyUp.Should().BeEqualTo(5);
        await tick2.ProxyDown.Should().BeEqualTo(20);
        await tick2.DirectUp.Should().BeEqualTo(0);
        await tick2.DirectDown.Should().BeEqualTo(0);
        await tick2.NodeTrafficDeltas!.Count.Should().BeEqualTo(1);
        await tick2.NodeTrafficDeltas[0].IndexId.Should().BeEqualTo("5412345678901234567");
        await tick2.NodeTrafficDeltas[0].Up.Should().BeEqualTo(5);
        await tick2.NodeTrafficDeltas[0].Down.Should().BeEqualTo(20);
    }

    [Test]
    public async Task ParseOutput_PolicyGroupRoutingNodeAndSubKbAccumulation_ShouldAggregateAccurately()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Jray);
        var service = new StatisticsXrayService(config, _ => Task.CompletedTask, autoStart: false);

        var tick1 = service.ParseOutput("""
        {
          "stats": {
            "outbound": {
              "group-1-proxy-USGroup-1-US1": { "uplink": 300, "downlink": 500 },
              "group-1-proxy-USGroup-2-US2": { "uplink": 300, "downlink": 400 }
            }
          }
        }
        """);
        await tick1!.ProxyUp.Should().BeEqualTo(0);
        await tick1.ProxyDown.Should().BeEqualTo(0);

        var tick2 = service.ParseOutput("""
        {
          "stats": {
            "outbound": {
              "group-1-proxy-USGroup-1-US1": { "uplink": 700, "downlink": 1200 },
              "group-1-proxy-USGroup-2-US2": { "uplink": 500, "downlink": 1000 }
            }
          }
        }
        """);
        await tick2!.ProxyUp.Should().BeEqualTo(1);
        await tick2.ProxyDown.Should().BeEqualTo(2);
        await tick2.NodeTrafficDeltas!.Count.Should().BeEqualTo(1);
        await tick2.NodeTrafficDeltas[0].IndexId.Should().BeEqualTo("group-1");
        await tick2.NodeTrafficDeltas[0].Up.Should().BeEqualTo(1);
        await tick2.NodeTrafficDeltas[0].Down.Should().BeEqualTo(2);
    }

    [Test]
    public async Task ParseOutput_CoreRestart_ShouldResetBaselineAndCountNewTraffic()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Jray);
        var service = new StatisticsXrayService(config, _ => Task.CompletedTask, autoStart: false);

        var beforeRestart = service.ParseOutput("""
        {
          "stats": {
            "outbound": {
              "proxy": { "uplink": 10240, "downlink": 102400 },
              "usa-id-proxy-USA-Pro1197": { "uplink": 20480, "downlink": 204800 }
            }
          }
        }
        """);
        await beforeRestart!.ProxyDown.Should().BeEqualTo(300);

        var afterRestart = service.ParseOutput("""
        {
          "stats": {
            "outbound": {
              "proxy": { "uplink": 0, "downlink": 2048 },
              "usa-id-proxy-USA-Pro1197": { "uplink": 1024, "downlink": 5120 }
            }
          }
        }
        """);
        await afterRestart.Should().NotBeNull();
        await afterRestart!.ProxyUp.Should().BeEqualTo(1);
        await afterRestart.ProxyDown.Should().BeEqualTo(7);

        var nextTick = service.ParseOutput("""
        {
          "stats": {
            "outbound": {
              "proxy": { "uplink": 0, "downlink": 4096 },
              "usa-id-proxy-USA-Pro1197": { "uplink": 2048, "downlink": 12288 }
            }
          }
        }
        """);
        await nextTick!.ProxyUp.Should().BeEqualTo(1);
        await nextTick.ProxyDown.Should().BeEqualTo(9);
        await nextTick.NodeTrafficDeltas!.First(d => d.IndexId == "usa-id").Down.Should().BeEqualTo(7);
        await nextTick.NodeTrafficDeltas!.First(d => d.IndexId == string.Empty).Down.Should().BeEqualTo(2);
    }

    [Test]
    [NotInParallel("StatisticsManager")]
    public async Task StatisticsManager_ShouldAttributeRoutingNodeTrafficWithoutPollutingMainActiveNode()
    {
        SQLiteHelper.Instance.CreateTable<ProfileItem>();
        SQLiteHelper.Instance.CreateTable<ServerStatItem>();

        var mainId = $"stat-main-{Guid.NewGuid():N}";
        var usaId = $"stat-usa-{Guid.NewGuid():N}";

        await SQLiteHelper.Instance.ReplaceAsync(new ProfileItem { IndexId = mainId, Remarks = "JP-Main" });
        await SQLiteHelper.Instance.ReplaceAsync(new ProfileItem { IndexId = usaId, Remarks = "USA-Pro1197" });

        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Jray);
        config.IndexId = mainId;
        config.GuiItem.EnableStatistics = true;
        config.GuiItem.DisplayRealTimeSpeed = true;

        var received = new List<ServerSpeedItem>();
        await StatisticsManager.Instance.Init(config, item =>
        {
            received.Add(item);
            return Task.CompletedTask;
        }, startServices: false);

        var parser = new StatisticsXrayService(config, _ => Task.CompletedTask, autoStart: false);

        // Tick 1: Only USA-Pro1197 carries traffic (e.g. geosite:google -> USA-Pro1197)
        var speed1 = parser.ParseOutput($$"""
        {
          "stats": {
            "outbound": {
              "proxy": { "uplink": 0, "downlink": 0 },
              "{{usaId}}-proxy-USA-Pro1197": { "uplink": 5120, "downlink": 20480 },
              "direct": { "uplink": 1024, "downlink": 2048 }
            }
          }
        }
        """)!;

        await StatisticsManager.Instance.UpdateServerStat(speed1);

        var statsAfterTick1 = StatisticsManager.Instance.ServerStat;
        var mainStat1 = statsAfterTick1.First(s => s.IndexId == mainId);
        var usaStat1 = statsAfterTick1.First(s => s.IndexId == usaId);

        // Main node MUST remain 0 (not polluted by USA-Pro1197 traffic)
        await mainStat1.TodayUp.Should().BeEqualTo(0);
        await mainStat1.TodayDown.Should().BeEqualTo(0);
        await mainStat1.TotalUp.Should().BeEqualTo(0);
        await mainStat1.TotalDown.Should().BeEqualTo(0);

        // USA-Pro1197 MUST receive its exact traffic
        await usaStat1.TodayUp.Should().BeEqualTo(5);
        await usaStat1.TodayDown.Should().BeEqualTo(20);
        await usaStat1.TotalUp.Should().BeEqualTo(5);
        await usaStat1.TotalDown.Should().BeEqualTo(20);

        // Published speed for status bar MUST include USA-Pro1197's speed
        await received.Count.Should().BeEqualTo(1);
        await received[0].ProxyUp.Should().BeEqualTo(5);
        await received[0].ProxyDown.Should().BeEqualTo(20);
        await received[0].DirectUp.Should().BeEqualTo(1);
        await received[0].DirectDown.Should().BeEqualTo(2);
        await received[0].NodeStats.Should().NotBeNull();
        await received[0].NodeStats!.Count.Should().BeEqualTo(1);
        await received[0].NodeStats![0].IndexId.Should().BeEqualTo(usaId);
        await received[0].NodeStats![0].TodayDown.Should().BeEqualTo(20);

        // Tick 2: Both main node and USA-Pro1197 carry traffic
        var speed2 = parser.ParseOutput($$"""
        {
          "stats": {
            "outbound": {
              "proxy": { "uplink": 3072, "downlink": 7168 },
              "{{usaId}}-proxy-USA-Pro1197": { "uplink": 7168, "downlink": 30720 },
              "direct": { "uplink": 1024, "downlink": 2048 }
            }
          }
        }
        """)!;

        await StatisticsManager.Instance.UpdateServerStat(speed2);

        var statsAfterTick2 = StatisticsManager.Instance.ServerStat;
        var mainStat2 = statsAfterTick2.First(s => s.IndexId == mainId);
        var usaStat2 = statsAfterTick2.First(s => s.IndexId == usaId);

        await mainStat2.TodayUp.Should().BeEqualTo(3);
        await mainStat2.TodayDown.Should().BeEqualTo(7);
        await usaStat2.TodayUp.Should().BeEqualTo(7);
        await usaStat2.TodayDown.Should().BeEqualTo(30);

        await received[1].ProxyUp.Should().BeEqualTo(5);
        await received[1].ProxyDown.Should().BeEqualTo(17);
        await received[1].NodeStats!.Count.Should().BeEqualTo(2);

        // Tick 3: Sing-box fallback (NodeTrafficDeltas == null) should attribute to active node
        await StatisticsManager.Instance.UpdateServerStat(new ServerSpeedItem
        {
            ProxyUp = 4,
            ProxyDown = 8,
        });

        var mainStat3 = StatisticsManager.Instance.ServerStat.First(s => s.IndexId == mainId);
        await mainStat3.TodayUp.Should().BeEqualTo(7);
        await mainStat3.TodayDown.Should().BeEqualTo(15);

        // Cleanup test rows
        await SQLiteHelper.Instance.ExecuteAsync($"delete from ServerStatItem where indexId in ('{mainId}', '{usaId}')");
        await SQLiteHelper.Instance.ExecuteAsync($"delete from ProfileItem where indexId in ('{mainId}', '{usaId}')");
    }

    [Test]
    [NotInParallel("StatisticsManager")]
    public async Task StatisticsManager_WhenRoutingNodeIsSameAsMainNode_ShouldCombineTrafficCleanly()
    {
        SQLiteHelper.Instance.CreateTable<ProfileItem>();
        SQLiteHelper.Instance.CreateTable<ServerStatItem>();

        var usaId = $"stat-same-{Guid.NewGuid():N}";
        await SQLiteHelper.Instance.ReplaceAsync(new ProfileItem { IndexId = usaId, Remarks = "USA-Pro1197" });

        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Jray);
        config.IndexId = usaId;
        config.GuiItem.EnableStatistics = true;
        config.GuiItem.DisplayRealTimeSpeed = true;

        ServerSpeedItem? lastPublished = null;
        await StatisticsManager.Instance.Init(config, item =>
        {
            lastPublished = item;
            return Task.CompletedTask;
        }, startServices: false);

        var parser = new StatisticsXrayService(config, _ => Task.CompletedTask, autoStart: false);
        var speed = parser.ParseOutput($$"""
        {
          "stats": {
            "outbound": {
              "proxy": { "uplink": 4096, "downlink": 8192 },
              "{{usaId}}-proxy-USA-Pro1197": { "uplink": 6144, "downlink": 12288 }
            }
          }
        }
        """)!;

        await StatisticsManager.Instance.UpdateServerStat(speed);

        var stat = StatisticsManager.Instance.ServerStat.First(s => s.IndexId == usaId);
        await stat.TodayUp.Should().BeEqualTo(10);
        await stat.TodayDown.Should().BeEqualTo(20);
        await lastPublished!.ProxyUp.Should().BeEqualTo(10);
        await lastPublished.ProxyDown.Should().BeEqualTo(20);
        await lastPublished.NodeStats!.Count.Should().BeEqualTo(1);
        await lastPublished.NodeStats![0].IndexId.Should().BeEqualTo(usaId);
        await lastPublished.NodeStats![0].TodayDown.Should().BeEqualTo(20);

        await SQLiteHelper.Instance.ExecuteAsync($"delete from ServerStatItem where indexId = '{usaId}'");
        await SQLiteHelper.Instance.ExecuteAsync($"delete from ProfileItem where indexId = '{usaId}'");
    }
}
