namespace ServiceLib.Models.Dto;

[Serializable]
public class ServerSpeedItem : ServerStatItem
{
    public long ProxyUp { get; set; }

    public long ProxyDown { get; set; }

    public long DirectUp { get; set; }

    public long DirectDown { get; set; }

    public List<NodeTrafficDelta>? NodeTrafficDeltas { get; set; }

    public List<ServerStatItem>? NodeStats { get; set; }
}

[Serializable]
public class NodeTrafficDelta
{
    public string IndexId { get; set; } = string.Empty;

    public long Up { get; set; }

    public long Down { get; set; }
}

[Serializable]
public class TrafficItem
{
    public ulong Up { get; set; }

    public ulong Down { get; set; }
}
