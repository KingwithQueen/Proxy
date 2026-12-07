namespace ServiceLib.Manager;

public class StatisticsManager
{
    private static readonly Lazy<StatisticsManager> instance = new(() => new());
    public static StatisticsManager Instance => instance.Value;

    private readonly SemaphoreSlim _statLock = new(1, 1);
    private readonly object _listSync = new();
    private Config _config;
    private List<ServerStatItem> _lstServerStat = [];
    private Func<ServerSpeedItem, Task>? _updateFunc;

    private StatisticsXrayService? _statisticsXray;
    private StatisticsSingboxService? _statisticsSingbox;
    private static readonly string _tag = "StatisticsHandler";

    public List<ServerStatItem> ServerStat
    {
        get
        {
            lock (_listSync)
            {
                return [.. _lstServerStat];
            }
        }
    }

    public async Task Init(Config config, Func<ServerSpeedItem, Task> updateFunc, bool startServices = true)
    {
        _config = config;
        _updateFunc = updateFunc;
        if (config.GuiItem.EnableStatistics || _config.GuiItem.DisplayRealTimeSpeed)
        {
            await InitData();

            if (startServices)
            {
                _statisticsXray = new StatisticsXrayService(config, UpdateServerStatHandler);
                _statisticsSingbox = new StatisticsSingboxService(config, UpdateServerStatHandler);
            }
        }
    }

    public void Reset()
    {
        _statisticsXray?.Reset();
    }

    public void Close()
    {
        try
        {
            _statisticsXray?.Close();
            _statisticsSingbox?.Close();
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    public async Task ClearAllServerStatistics()
    {
        await _statLock.WaitAsync();
        try
        {
            await SQLiteHelper.Instance.ExecuteAsync($"delete from ServerStatItem ");
            lock (_listSync)
            {
                _lstServerStat = [];
            }
        }
        finally
        {
            _statLock.Release();
        }
    }

    public async Task SaveTo()
    {
        await _statLock.WaitAsync();
        try
        {
            List<ServerStatItem> snapshot;
            lock (_listSync)
            {
                snapshot = [.. _lstServerStat];
            }

            if (snapshot.Count > 0)
            {
                await SQLiteHelper.Instance.UpdateAllAsync(snapshot);
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
        finally
        {
            _statLock.Release();
        }
    }

    public async Task CloneServerStatItem(string indexId, string toIndexId)
    {
        if (indexId == toIndexId)
        {
            return;
        }

        await _statLock.WaitAsync();
        try
        {
            ServerStatItem? stat;
            lock (_listSync)
            {
                stat = _lstServerStat.FirstOrDefault(t => t.IndexId == indexId);
            }
            if (stat == null)
            {
                return;
            }

            var toStat = JsonUtils.DeepCopy(stat);
            toStat.IndexId = toIndexId;
            await SQLiteHelper.Instance.ReplaceAsync(toStat);
            lock (_listSync)
            {
                _lstServerStat.Add(toStat);
            }
        }
        finally
        {
            _statLock.Release();
        }
    }

    private async Task InitData()
    {
        await _statLock.WaitAsync();
        try
        {
            await SQLiteHelper.Instance.ExecuteAsync($"delete from ServerStatItem where indexId not in ( select indexId from ProfileItem )");

            var ticks = DateTime.Now.Date.Ticks;
            await SQLiteHelper.Instance.ExecuteAsync($"update ServerStatItem set todayUp = 0,todayDown=0,dateNow={ticks} where dateNow<>{ticks}");

            var loaded = await SQLiteHelper.Instance.TableAsync<ServerStatItem>().ToListAsync();
            lock (_listSync)
            {
                _lstServerStat = loaded;
            }
        }
        finally
        {
            _statLock.Release();
        }
    }

    public async Task UpdateServerStat(ServerSpeedItem server)
    {
        await _statLock.WaitAsync();
        try
        {
            var updatedStats = new List<ServerStatItem>();

            if (server.NodeTrafficDeltas != null)
            {
                foreach (var delta in server.NodeTrafficDeltas)
                {
                    var targetIndexId = string.IsNullOrEmpty(delta.IndexId) ? _config.IndexId : delta.IndexId;
                    if (string.IsNullOrEmpty(targetIndexId) || (delta.Up <= 0 && delta.Down <= 0))
                    {
                        continue;
                    }

                    var statItem = await GetOrCreateServerStatItem(targetIndexId);
                    if (statItem == null)
                    {
                        continue;
                    }

                    statItem.TodayUp += Math.Max(0, delta.Up);
                    statItem.TodayDown += Math.Max(0, delta.Down);
                    statItem.TotalUp += Math.Max(0, delta.Up);
                    statItem.TotalDown += Math.Max(0, delta.Down);

                    if (!updatedStats.Contains(statItem))
                    {
                        updatedStats.Add(statItem);
                    }
                }
            }
            else if (server.ProxyUp != 0 || server.ProxyDown != 0)
            {
                var activeStat = await GetOrCreateServerStatItem(_config.IndexId);
                if (activeStat != null)
                {
                    activeStat.TodayUp += server.ProxyUp;
                    activeStat.TodayDown += server.ProxyDown;
                    activeStat.TotalUp += server.ProxyUp;
                    activeStat.TotalDown += server.ProxyDown;
                    updatedStats.Add(activeStat);
                }
            }

            var mainStat = await GetOrCreateServerStatItem(_config.IndexId);
            server.IndexId = _config.IndexId;
            if (mainStat != null)
            {
                server.TodayUp = mainStat.TodayUp;
                server.TodayDown = mainStat.TodayDown;
                server.TotalUp = mainStat.TotalUp;
                server.TotalDown = mainStat.TotalDown;
            }

            if (updatedStats.Count > 0)
            {
                server.NodeStats = updatedStats
                    .Select(s => new ServerStatItem
                    {
                        IndexId = s.IndexId,
                        TodayUp = s.TodayUp,
                        TodayDown = s.TodayDown,
                        TotalUp = s.TotalUp,
                        TotalDown = s.TotalDown,
                        DateNow = s.DateNow,
                    })
                    .ToList();
            }
        }
        finally
        {
            _statLock.Release();
        }

        if (_updateFunc != null)
        {
            await _updateFunc.Invoke(server);
        }
    }

    private async Task UpdateServerStatHandler(ServerSpeedItem server)
    {
        await UpdateServerStat(server);
    }

    private async Task<ServerStatItem?> GetOrCreateServerStatItem(string? indexId)
    {
        if (string.IsNullOrEmpty(indexId))
        {
            return null;
        }

        var ticks = DateTime.Now.Date.Ticks;
        ServerStatItem? statItem;
        lock (_listSync)
        {
            statItem = _lstServerStat.FirstOrDefault(t => t.IndexId == indexId);
        }

        if (statItem == null)
        {
            statItem = new ServerStatItem
            {
                IndexId = indexId,
                TotalUp = 0,
                TotalDown = 0,
                TodayUp = 0,
                TodayDown = 0,
                DateNow = ticks
            };
            await SQLiteHelper.Instance.ReplaceAsync(statItem);
            lock (_listSync)
            {
                _lstServerStat.Add(statItem);
            }
        }

        if (statItem.DateNow != ticks)
        {
            statItem.TodayUp = 0;
            statItem.TodayDown = 0;
            statItem.DateNow = ticks;
        }

        return statItem;
    }
}
