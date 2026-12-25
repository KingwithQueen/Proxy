namespace ServiceLib.Tests.CoreConfig.V2ray;

public class JrayAnytlsConfigTests
{
    [Test]
    public async Task GenerateClientConfigContent_AnytlsWithJray_ShouldGenerateAnytlsOutbound()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Jray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var anytlsNode = new ProfileItem
        {
            IndexId = "n-anytls",
            ConfigType = EConfigType.Anytls,
            CoreType = ECoreType.Jray,
            Remarks = "anytls-jray",
            Address = "anytls.example.com",
            Port = 443,
            Password = "secret-password",
            StreamSecurity = Global.StreamSecurity,
            Sni = "sni.example.com",
            Fingerprint = "chrome",
        };

        var validatorResult = NodeValidator.Validate(anytlsNode, ECoreType.Jray);
        await validatorResult.Success.Should().BeTrue();
        await NodeValidator.Validate(anytlsNode, ECoreType.Xray).Success.Should().BeFalse();

        var context = CoreConfigTestFactory.CreateContext(config, anytlsNode, ECoreType.Jray);
        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();

        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");
        await result.Data.Should().NotBeNull();

        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString());
        await cfg.Should().NotBeNull();
        var proxyOutbound = cfg!.outbounds.FirstOrDefault(o => o.tag == Global.ProxyTag);
        await proxyOutbound.Should().NotBeNull();
        await proxyOutbound!.protocol.Should().BeEqualTo("anytls");
        await proxyOutbound.settings.address?.ToString().Should().BeEqualTo("anytls.example.com");
        await proxyOutbound.settings.port.Should().BeEqualTo(443);
        await proxyOutbound.settings.password.Should().BeEqualTo("secret-password");
        await proxyOutbound.streamSettings.network.Should().BeEqualTo("raw");
        await proxyOutbound.streamSettings.security.Should().BeEqualTo("tls");
        await proxyOutbound.streamSettings.tlsSettings?.serverName.Should().BeEqualTo("sni.example.com");
        await proxyOutbound.streamSettings.tlsSettings?.fingerprint.Should().BeEqualTo("chrome");
    }

    [Test]
    public async Task InsecureNodeChecker_AnytlsWithoutTlsOnPublicHost_ShouldBeInsecureForJray()
    {
        var insecureAnytls = new ProfileItem
        {
            IndexId = "n-anytls-insecure",
            ConfigType = EConfigType.Anytls,
            CoreType = ECoreType.Jray,
            Address = "anytls.public.org",
            Port = 443,
            Password = "secret",
            StreamSecurity = string.Empty,
        };
        await InsecureNodeChecker.IsInsecure(insecureAnytls, ECoreType.Jray).Should().BeTrue();

        var tlsAnytls = new ProfileItem
        {
            IndexId = "n-anytls-tls",
            ConfigType = EConfigType.Anytls,
            CoreType = ECoreType.Jray,
            Address = "anytls.public.org",
            Port = 443,
            Password = "secret",
            StreamSecurity = Global.StreamSecurity,
        };
        await InsecureNodeChecker.IsInsecure(tlsAnytls, ECoreType.Jray).Should().BeFalse();
    }
}
