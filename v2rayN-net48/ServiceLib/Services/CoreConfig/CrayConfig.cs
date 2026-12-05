using System.Globalization;

namespace ServiceLib.Services.CoreConfig;

public static class CrayConfig
{
    private const string Ss2022Aes128 = "2022-blake3-aes-128-gcm";
    private const string Ss2022Aes256 = "2022-blake3-aes-256-gcm";
    private const string Ss2022Chacha20 = "2022-blake3-chacha20-poly1305";
    private const int MaxProxyCredentialBytes = 255;

    public static IReadOnlyList<string> ShadowsocksMethods { get; } =
        Array.AsReadOnly(new[]
        {
            "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305",
            "xchacha20-ietf-poly1305", "xchacha20-poly1305", "none",
            Ss2022Aes128, Ss2022Aes256, Ss2022Chacha20,
        });

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true,
    };

    public static bool Supports(EConfigType type) =>
        type is EConfigType.VMess or EConfigType.VLESS or EConfigType.Trojan or EConfigType.Anytls
            or EConfigType.Shadowsocks or EConfigType.SOCKS or EConfigType.HTTP;

    public static bool IsPasswordOptional(ProfileItem node, ECoreType coreType) =>
        coreType == ECoreType.Cray && node.ConfigType == EConfigType.Shadowsocks &&
        Is(node.GetProtocolExtra().SsMethod, Global.None);

    public static bool IsShadowsocks2022(string? method) =>
        method?.Trim().ToLowerInvariant() is Ss2022Aes128 or Ss2022Aes256 or Ss2022Chacha20;

    public static string? ValidateNode(ProfileItem node)
    {
        var type = node.ConfigType;
        if (!Supports(type))
        {
            return string.Format(ResUI.MsgCoreNotSupportProtocol, nameof(ECoreType.Cray), type);
        }
        if (string.IsNullOrWhiteSpace(node.Address) || node.Port is < 1 or > 65535)
        {
            return ResUI.CheckServerSettings;
        }

        var extra = node.GetProtocolExtra();
        var transport = node.GetTransportExtra();
        var hasHttpUpgrade = Is(node.Network, nameof(ETransport.httpupgrade));
        var hasRawTransport = string.IsNullOrWhiteSpace(node.Network) || Is(node.Network, "tcp") || Is(node.Network, "raw");
        if ((!hasRawTransport && !hasHttpUpgrade) ||
            (hasRawTransport && HasText(transport.RawHeaderType) && !Is(transport.RawHeaderType, Global.None)) ||
            (hasHttpUpgrade && (type == EConfigType.Anytls || HasText(transport.XhttpExtra, transport.XhttpMode) ||
                (transport.Path?.Contains("?ed=") ?? false) || (transport.Path?.Contains("&ed=") ?? false))))
        {
            return ResUI.CrayTcpOnly;
        }

        if (node.MuxEnabled == true || extra.Uot == true || HasText(extra.Flow, node.Finalmask, extra.HttpHeaders))
        {
            return ResUI.CrayUnsupportedNodeOptions;
        }

        var stream = node.StreamSecurity;
        var useTls = UsesTls(node);
        if ((!string.IsNullOrWhiteSpace(stream) && !Is(stream, Global.None) && !Is(stream, Global.StreamSecurity)) ||
            ((type is EConfigType.Trojan or EConfigType.Anytls) && Is(stream, Global.None)) ||
            (useTls && ((!string.IsNullOrWhiteSpace(node.Fingerprint) && !Is(node.Fingerprint, Global.None)) ||
                HasText(node.Cert, node.CertSha, node.EchConfigList, node.VerifyPeerCertByName))))
        {
            return ResUI.CrayUnsupportedTlsOptions;
        }

        if ((type is EConfigType.VMess or EConfigType.VLESS) &&
            !Guid.TryParseExact(node.Password?.Trim(), "D", out _))
        {
            return ResUI.CrayRequiresUuid;
        }

        if (type == EConfigType.VMess &&
            ((!string.IsNullOrWhiteSpace(extra.AlterId) &&
                (!int.TryParse(extra.AlterId, out var alterId) || alterId != 0)) ||
                !Global.VmessSecurities.Contains(VmessSecurity(extra))))
        {
            return ResUI.CrayUnsupportedVmessOptions;
        }

        if (type == EConfigType.VLESS && HasText(extra.VlessEncryption) && !Is(extra.VlessEncryption, Global.None))
        {
            return ResUI.CrayUnsupportedVlessEncryption;
        }

        if (type == EConfigType.Shadowsocks)
        {
            var method = extra.SsMethod?.Trim().ToLowerInvariant();
            if (!ShadowsocksMethods.Contains(method))
            {
                return ResUI.CrayUnsupportedShadowsocksMethod;
            }
            if (IsShadowsocks2022(method) && !string.IsNullOrEmpty(node.Password) &&
                !ValidShadowsocks2022Keys(method!, node.Password))
            {
                return ResUI.CrayInvalidShadowsocks2022Keys;
            }
        }

        if (type is EConfigType.HTTP or EConfigType.SOCKS)
        {
            if (string.IsNullOrEmpty(node.Username) && string.IsNullOrEmpty(node.Password))
            {
                return null;
            }
            if (string.IsNullOrEmpty(node.Username) || string.IsNullOrEmpty(node.Password) ||
                Encoding.UTF8.GetByteCount(node.Username) > MaxProxyCredentialBytes ||
                Encoding.UTF8.GetByteCount(node.Password) > MaxProxyCredentialBytes ||
                (type == EConfigType.HTTP && node.Username.Contains(':')))
            {
                return ResUI.CrayRequiresCredentialsPair;
            }
            return null;
        }

        return string.IsNullOrEmpty(node.Password) && !IsPasswordOptional(node, ECoreType.Cray)
            ? ResUI.FillPassword
            : null;
    }

    public static async Task<string?> ValidateContext(CoreConfigContext context, bool isSpeedtest)
    {
        var nodeError = ValidateNode(context.Node);
        if (nodeError is not null)
        {
            return nodeError;
        }

        if (!isSpeedtest)
        {
            var inbound = context.AppConfig.Inbound.FirstOrDefault();
            if (context.IsTunEnabled || inbound is { AllowLANConn: true } or { SecondLocalPortEnabled: true } ||
                HasText(inbound?.User, inbound?.Pass))
            {
                return ResUI.CrayLoopbackOnly;
            }
        }

        if (!string.IsNullOrWhiteSpace(context.Node.Subid))
        {
            var subscription = await AppManager.Instance.GetSubItem(context.Node.Subid);
            if (HasText(subscription?.PrevProfile, subscription?.NextProfile))
            {
                return ResUI.CrayNoProxyChain;
            }
        }

        return null;
    }

    public static RetResult Generate(ProfileItem node, int mixedPort)
    {
        var error = ValidateNode(node);
        if (error is not null)
        {
            return new RetResult(false, error);
        }
        if (mixedPort is < 1 or > 65535)
        {
            return new RetResult(false, ResUI.FillLocalListeningPort);
        }

        try
        {
            var extra = node.GetProtocolExtra();
            var useTls = UsesTls(node);
            var usesUuid = node.ConfigType is EConfigType.VMess or EConfigType.VLESS;
            var usesLogin = node.ConfigType is EConfigType.HTTP or EConfigType.SOCKS;
            var hasHttpUpgrade = Is(node.Network, nameof(ETransport.httpupgrade));
            var transport = node.GetTransportExtra();
            var sni = node.Sni?.Trim().NullIfEmpty();
            if (useTls && !hasHttpUpgrade)
            {
                sni ??= Utils.String2List(transport.Host)?.FirstOrDefault()?.Trim().NullIfEmpty();
            }
            var result = JsonSerializer.Serialize(new
            {
                protocol = Global.ProtocolTypes[node.ConfigType],
                server = NormalizeHost(node.Address),
                server_port = node.Port,
                username = usesLogin ? node.Username.NullIfEmpty() : null,
                password = usesUuid || IsPasswordOptional(node, ECoreType.Cray) ? null : node.Password.NullIfEmpty(),
                uuid = usesUuid ? Guid.ParseExact(node.Password.Trim(), "D").ToString("D") : null,
                alter_id = node.ConfigType == EConfigType.VMess ? (int?)0 : null,
                security = node.ConfigType == EConfigType.VMess ? VmessSecurity(extra) : null,
                encryption = node.ConfigType == EConfigType.VLESS ? Global.None : null,
                method = node.ConfigType == EConfigType.Shadowsocks ? extra.SsMethod?.Trim().ToLowerInvariant() : null,
                transport = hasHttpUpgrade ? nameof(ETransport.httpupgrade) : null,
                transport_host = hasHttpUpgrade ? transport.Host?.Trim().NullIfEmpty() : null,
                transport_path = hasHttpUpgrade ? transport.Path?.Trim().NullIfEmpty() : null,
                tls = useTls,
                sni = useTls && sni is not null ? NormalizeHost(sni) : null,
                verify_tls = useTls ? (bool?)!node.GetAllowInsecure() : null,
                alpn = useTls ? node.GetAlpn() : null,
                mixed_port = mixedPort,
            }, JsonOptions);
            return new RetResult(true, data: result, msg: null);
        }
        catch (ArgumentException)
        {
            return new RetResult(false, ResUI.CheckServerSettings);
        }
    }

    private static bool UsesTls(ProfileItem node) =>
        node.ConfigType is EConfigType.Trojan or EConfigType.Anytls || Is(node.StreamSecurity, Global.StreamSecurity);

    private static bool ValidShadowsocks2022Keys(string method, string password)
    {
        var keys = password.Split(':');
        var maxKeys = method == Ss2022Chacha20 ? 1 : 9;
        var keySize = method == Ss2022Aes128 ? 16 : 32;
        return keys.Length <= maxKeys && keys.All(key => HasKeySize(key, keySize));
    }

    private static bool HasKeySize(string key, int keySize)
    {
        try
        {
            return Convert.FromBase64String(key).Length == keySize && !key.Any(char.IsWhiteSpace);
        }
        catch (FormatException)
        {
            return Encoding.UTF8.GetByteCount(key) == keySize;
        }
    }

    private static string VmessSecurity(ProtocolExtraItem extra) =>
        extra.VmessSecurity?.Trim().NullIfEmpty()?.ToLowerInvariant() ?? "auto";

    private static string NormalizeHost(string host) =>
        IPAddress.TryParse(host.Trim(), out var address) ? address.ToString() : new IdnMapping().GetAscii(host.Trim());

    private static bool Is(string? value, string expected) =>
        string.Equals(value?.Trim(), expected, StringComparison.OrdinalIgnoreCase);

    private static bool HasText(params string?[] values) => values.Any(value => !string.IsNullOrWhiteSpace(value));
}
