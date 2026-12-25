namespace ServiceLib.Services.Statistics;

public enum OutboundStatsKind
{
    Ignore,
    Direct,
    MainProxy,
    NodeProxy,
}

public class StatisticsXrayService
{
    private const long linkBase = 1024;
    private const string DirectBucketKey = "direct";
    private const string MainProxyBucketKey = "main";
    private const string NodeBucketPrefix = "node:";
    private static readonly string ProxyTagPrefix = $"{Global.ProxyTag}-";
    private static readonly string RoutingProxyTagMarker = $"-{Global.ProxyTag}-";

    private readonly Dictionary<string, (long Up, long Down)> _lastBucketRawBytes = new(StringComparer.Ordinal);
    private readonly object _statsLock = new();
    private readonly Config _config;
    private CancellationTokenSource? _cts;
    private readonly Func<ServerSpeedItem, Task>? _updateFunc;
    private string Url => $"{Global.HttpProtocol}{Global.Loopback}:{AppManager.Instance.StatePort}/debug/vars";
    private static readonly string _tag = "StatisticsXrayService";

    public StatisticsXrayService(Config config, Func<ServerSpeedItem, Task> updateFunc, bool autoStart = true)
    {
        _config = config;
        _updateFunc = updateFunc;

        if (autoStart)
        {
            Task.Run(Run);
        }
    }

    public void Reset()
    {
        lock (_statsLock)
        {
            _lastBucketRawBytes.Clear();
        }
    }

    public void Close()
    {
        try
        {
            _cts?.Cancel();
            _cts?.Dispose();
            _cts = null;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    public static OutboundStatsKind ClassifyOutboundTag(string? tag, out string? nodeIndexId)
    {
        nodeIndexId = null;
        if (string.IsNullOrEmpty(tag))
        {
            return OutboundStatsKind.Ignore;
        }

        if (string.Equals(tag, Global.DirectTag, StringComparison.Ordinal))
        {
            return OutboundStatsKind.Direct;
        }

        if (string.Equals(tag, Global.BlockTag, StringComparison.Ordinal)
            || string.Equals(tag, Global.DnsOutboundTag, StringComparison.Ordinal)
            || string.Equals(tag, Global.DirectDnsTag, StringComparison.Ordinal)
            || tag.StartsWith("chain-", StringComparison.Ordinal)
            || tag.StartsWith("fragment-", StringComparison.Ordinal))
        {
            return OutboundStatsKind.Ignore;
        }

        if (string.Equals(tag, Global.ProxyTag, StringComparison.Ordinal)
            || tag.StartsWith(ProxyTagPrefix, StringComparison.Ordinal))
        {
            return OutboundStatsKind.MainProxy;
        }

        var markerIndex = tag.IndexOf(RoutingProxyTagMarker, StringComparison.Ordinal);
        if (markerIndex > 0)
        {
            nodeIndexId = tag[..markerIndex];
            return OutboundStatsKind.NodeProxy;
        }

        return OutboundStatsKind.Ignore;
    }

    private async Task Run()
    {
        Close();
        _cts = new CancellationTokenSource();
        var token = _cts.Token;

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
        {
            try
            {
                if (AppManager.Instance.RunningCoreType is not (ECoreType.Xray or ECoreType.Jray))
                {
                    continue;
                }

                using var httpClient = HttpClientHelper.Instance.GetHttpClient(false);
                var result = await httpClient.GetStringAsync(Url, token).ConfigureAwait(false);
                if (result != null)
                {
                    var server = ParseOutput(result) ?? new ServerSpeedItem();
                    await _updateFunc!.Invoke(server);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                await Task.Delay(3000, token).ConfigureAwait(false);
            }
        }
    }

    public ServerSpeedItem? ParseOutput(string result)
    {
        try
        {
            var source = JsonUtils.Deserialize<V2rayMetricsVars>(result);
            if (source?.stats?.outbound == null)
            {
                return null;
            }

            var currentBuckets = new Dictionary<string, (long Up, long Down)>(StringComparer.Ordinal);
            foreach (var key in source.stats.outbound.Keys.Cast<string>())
            {
                var value = source.stats.outbound[key];
                if (value == null)
                {
                    continue;
                }

                var kind = ClassifyOutboundTag(key, out var nodeIndexId);
                if (kind == OutboundStatsKind.Ignore)
                {
                    continue;
                }

                var state = JsonUtils.Deserialize<V2rayMetricsVarsLink>(value.ToString());
                if (state == null)
                {
                    continue;
                }

                var bucketKey = kind switch
                {
                    OutboundStatsKind.Direct => DirectBucketKey,
                    OutboundStatsKind.MainProxy => MainProxyBucketKey,
                    OutboundStatsKind.NodeProxy => $"{NodeBucketPrefix}{nodeIndexId}",
                    _ => null,
                };
                if (bucketKey == null)
                {
                    continue;
                }

                var existing = currentBuckets.GetValueOrDefault(bucketKey);
                currentBuckets[bucketKey] = (existing.Up + state.uplink, existing.Down + state.downlink);
            }

            lock (_statsLock)
            {
                if (currentBuckets.Count == 0)
                {
                    _lastBucketRawBytes.Clear();
                    return null;
                }

                var coreRestarted = _lastBucketRawBytes.Any(kvp =>
                    !currentBuckets.TryGetValue(kvp.Key, out var cur)
                    || cur.Up < kvp.Value.Up
                    || cur.Down < kvp.Value.Down);

                if (coreRestarted)
                {
                    _lastBucketRawBytes.Clear();
                }

                ServerSpeedItem curItem = new()
                {
                    NodeTrafficDeltas = [],
                };

                foreach (var (bucketKey, curRaw) in currentBuckets)
                {
                    var prevRaw = _lastBucketRawBytes.GetValueOrDefault(bucketKey);
                    var deltaUp = (curRaw.Up / linkBase) - (prevRaw.Up / linkBase);
                    var deltaDown = (curRaw.Down / linkBase) - (prevRaw.Down / linkBase);
                    _lastBucketRawBytes[bucketKey] = curRaw;

                    if (bucketKey == DirectBucketKey)
                    {
                        curItem.DirectUp += deltaUp;
                        curItem.DirectDown += deltaDown;
                    }
                    else if (bucketKey == MainProxyBucketKey)
                    {
                        curItem.ProxyUp += deltaUp;
                        curItem.ProxyDown += deltaDown;
                        if (deltaUp > 0 || deltaDown > 0)
                        {
                            curItem.NodeTrafficDeltas.Add(new NodeTrafficDelta
                            {
                                IndexId = string.Empty,
                                Up = deltaUp,
                                Down = deltaDown,
                            });
                        }
                    }
                    else if (bucketKey.StartsWith(NodeBucketPrefix, StringComparison.Ordinal))
                    {
                        var nodeIndexId = bucketKey[NodeBucketPrefix.Length..];
                        curItem.ProxyUp += deltaUp;
                        curItem.ProxyDown += deltaDown;
                        if (deltaUp > 0 || deltaDown > 0)
                        {
                            curItem.NodeTrafficDeltas.Add(new NodeTrafficDelta
                            {
                                IndexId = nodeIndexId,
                                Up = deltaUp,
                                Down = deltaDown,
                            });
                        }
                    }
                }

                return curItem;
            }
        }
        catch
        {
            // ignored
        }

        return null;
    }
}
