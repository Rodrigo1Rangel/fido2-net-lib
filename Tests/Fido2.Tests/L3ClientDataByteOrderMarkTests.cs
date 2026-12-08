using fido2_net_lib.Test;

using Fido2NetLib;
using Fido2NetLib.Cbor;
using Fido2NetLib.Exceptions;
using Fido2NetLib.Objects;

namespace Test;

/// <summary>
/// Covers §7.1 step 5 and §7.2 step 8: UTF-8 decode strips a leading byte order mark from clientDataJSON,
/// while the client data hash stays over the bytes as received.
/// </summary>
public class L3ClientDataByteOrderMarkTests : Fido2Tests.Attestation
{
    public L3ClientDataByteOrderMarkTests()
    {
        _attestationObject = new CborMap { { "fmt", "none" }, { "attStmt", new CborMap() } };
        _credentialPublicKey = Fido2Tests.MakeCredentialPublicKey(Fido2Tests._validCOSEParameters[0]);
    }

    [Fact]
    public async Task RegistrationWithAByteOrderMarkBeforeClientDataIsAcceptedAsync()
    {
        _byteOrderMarkBeforeClientData = true;

        var credential = await MakeAttestationResponseAsync();

        Assert.Equal(_credentialID, credential.Id);
    }

    [Fact]
    public async Task AssertionWithAByteOrderMarkBeforeClientDataIsAcceptedAsync()
    {
        var result = await L3AssertionHarness.AssertAsync(null, byteOrderMarkBeforeClientData: true);

        Assert.Equal(L3AssertionHarness.CredentialId, result.CredentialId);
    }

    [Fact]
    public void ClientDataThatIsOnlyAByteOrderMarkIsRejected()
    {
        var rawResponse = new AuthenticatorAssertionRawResponse
        {
            Type = PublicKeyCredentialType.PublicKey,
            Id = "8dA",
            RawId = L3AssertionHarness.CredentialId,
            Response = new AuthenticatorAssertionRawResponse.AssertionResponse
            {
                AuthenticatorData = new byte[37],
                Signature = [0x01],
                ClientDataJson = "﻿"u8.ToArray(),
            },
            ClientExtensionResults = new AuthenticationExtensionsClientOutputs(),
        };

        var ex = Assert.Throws<Fido2VerificationException>(() => AuthenticatorAssertionResponse.Parse(rawResponse));

        Assert.Equal(Fido2ErrorCode.MalformedAuthenticatorResponse, ex.Code);
    }
}
