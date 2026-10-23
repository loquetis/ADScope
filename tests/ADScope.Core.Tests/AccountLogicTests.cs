using ADScope.Core.Accounts;
using ADScope.Core.Security;

namespace ADScope.Core.Tests;

public class StaleAccountTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 18, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Older_than_threshold_is_stale()
    {
        var last = Now.AddDays(-90).AddSeconds(-1);
        var result = StaleAccountEvaluator.Evaluate(last, Now, 90, treatNeverLoggedOnAsStale: true);
        Assert.True(result.IsStale);
        Assert.Equal(StaleReason.Stale, result.Reason);
        Assert.True(result.Age > TimeSpan.FromDays(90));
    }

    [Fact]
    public void Exact_threshold_is_stale()
    {
        var cutoff = StaleAccountEvaluator.CutoffUtc(Now, 30);
        var result = StaleAccountEvaluator.Evaluate(cutoff, Now, 30, true);
        Assert.True(result.IsStale);
        Assert.Equal(TimeSpan.FromDays(30), result.Age);
    }

    [Fact]
    public void Newer_than_threshold_is_active()
    {
        var result = StaleAccountEvaluator.Evaluate(Now.AddDays(-5), Now, 30, true);
        Assert.False(result.IsStale);
        Assert.Equal(StaleReason.Active, result.Reason);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Never_logged_on_follows_policy(bool treatAsStale)
    {
        var result = StaleAccountEvaluator.Evaluate(null, Now, 90, treatAsStale);
        Assert.Equal(treatAsStale, result.IsStale);
        Assert.Equal(StaleReason.NeverLoggedOn, result.Reason);
        Assert.Null(result.Age);
    }

    [Fact]
    public void Future_logon_is_not_stale()
    {
        var result = StaleAccountEvaluator.Evaluate(Now.AddMinutes(10), Now, 1, true);
        Assert.False(result.IsStale);
        Assert.Equal(StaleReason.Active, result.Reason);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(36501)]
    public void Rejects_out_of_range_days(int days)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => StaleAccountEvaluator.CutoffUtc(Now, days));
    }

    [Fact]
    public void Cutoff_filetime_matches_evaluator_boundary()
    {
        var fileTime = StaleAccountEvaluator.CutoffFileTimeUtc(Now, 90);
        var cutoff = AdTime.ToDateTimeOffset(fileTime);
        Assert.NotNull(cutoff);
        Assert.True(StaleAccountEvaluator.Evaluate(cutoff, Now, 90, true).IsStale);
        Assert.False(StaleAccountEvaluator.Evaluate(cutoff.Value.AddSeconds(1), Now, 90, true).IsStale);
    }
}

public class PasswordExpiryTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 18, 0, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan MaxAge = TimeSpan.FromDays(90);

    [Fact]
    public void Never_expires_flag_wins()
    {
        var result = PasswordExpiryEvaluator.Evaluate(Now.AddDays(-80), MaxAge, passwordNeverExpires: true, false, Now, 14);
        Assert.True(result.NeverExpires);
        Assert.False(result.Expired);
        Assert.Null(result.ExpiresUtc);
    }

    [Fact]
    public void Domain_without_max_age_does_not_expire()
    {
        var result = PasswordExpiryEvaluator.Evaluate(Now.AddDays(-400), null, false, false, Now, 14);
        Assert.True(result.NeverExpires);
    }

    [Fact]
    public void Must_change_is_expired()
    {
        var result = PasswordExpiryEvaluator.Evaluate(null, MaxAge, false, mustChangeAtNextLogon: true, Now, 14);
        Assert.True(result.MustChangeAtNextLogon);
        Assert.True(result.Expired);
        Assert.False(result.NeverExpires);
    }

    [Fact]
    public void Classifies_expired_soon_and_healthy()
    {
        var expired = PasswordExpiryEvaluator.Evaluate(Now.AddDays(-100), MaxAge, false, false, Now, 15);
        Assert.True(expired.Expired);
        Assert.False(expired.ExpiresSoon);

        var soon = PasswordExpiryEvaluator.Evaluate(Now.AddDays(-80), MaxAge, false, false, Now, 15);
        Assert.False(soon.Expired);
        Assert.True(soon.ExpiresSoon);
        Assert.Equal(Now.AddDays(10), soon.ExpiresUtc);
        Assert.Equal(TimeSpan.FromDays(10), soon.Remaining);

        var healthy = PasswordExpiryEvaluator.Evaluate(Now.AddDays(-10), MaxAge, false, false, Now, 15);
        Assert.False(healthy.ExpiresSoon);
        Assert.False(healthy.Expired);
        Assert.Equal(TimeSpan.FromDays(80), healthy.Remaining);
    }

    [Fact]
    public void Computed_expiry_overrides_calculation()
    {
        var computed = Now.AddDays(3);
        var result = PasswordExpiryEvaluator.Evaluate(Now.AddDays(-1), MaxAge, false, false, Now, 14, computed);
        Assert.Equal(computed, result.ExpiresUtc);
        Assert.True(result.ExpiresSoon);
    }

    [Fact]
    public void Window_bounds_match_soon_and_expired()
    {
        var soonOnly = PasswordExpiryEvaluator.Window(MaxAge, 15, Now, includeAlreadyExpired: false);
        var upper = AdTime.ToDateTimeOffset(soonOnly.NewestPwdLastSetFileTime)!.Value;
        var lower = AdTime.ToDateTimeOffset(soonOnly.OldestPwdLastSetFileTime)!.Value;
        Assert.Equal(Now.AddDays(15) - MaxAge, upper);
        Assert.Equal(Now - MaxAge, lower);

        var withExpired = PasswordExpiryEvaluator.Window(MaxAge, 7, Now, includeAlreadyExpired: true);
        Assert.Null(withExpired.OldestPwdLastSetFileTime);
    }

    [Fact]
    public void Parses_negative_max_pwd_age()
    {
        var ticks = TimeSpan.FromDays(90).Ticks;
        var parsed = AdTime.ParseMaxPasswordAge(-ticks);
        Assert.Equal(TimeSpan.FromDays(90), parsed);
        Assert.Null(AdTime.ParseMaxPasswordAge(0));
    }
}

public class AccountFlagTests
{
    [Fact]
    public void Disable_bit_does_not_disturb_other_flags()
    {
        const int normalNever = AccountFlags.NormalAccount | AccountFlags.PasswordNeverExpires;
        var disabled = AccountFlags.WithDisabled(normalNever, disabled: true);
        Assert.True(AccountFlags.IsDisabled(disabled));
        Assert.True(AccountFlags.PasswordDoesNotExpire(disabled));
        Assert.Equal(normalNever, AccountFlags.WithDisabled(disabled, disabled: false));
    }

    [Fact]
    public void Lockout_and_expiry()
    {
        var now = new DateTimeOffset(2026, 10, 18, 0, 0, 0, TimeSpan.Zero);
        Assert.False(AccountFlags.IsLockedOut(0));
        Assert.True(AccountFlags.IsLockedOut(1));
        Assert.False(AccountFlags.IsAccountExpired(0, now));
        Assert.False(AccountFlags.IsAccountExpired(AccountFlags.AccountExpiresNever, now));
        var yesterday = AdTime.ToFileTimeUtc(now.AddDays(-1));
        Assert.True(AccountFlags.IsAccountExpired(yesterday, now));
        Assert.False(AccountFlags.IsAccountExpired(AdTime.ToFileTimeUtc(now.AddDays(1)), now));
    }

    [Fact]
    public void Group_classification()
    {
        var securityUniversal = GroupTypeParser.Classify(GroupTypeParser.SecurityEnabled | GroupTypeParser.Universal);
        Assert.Equal("Security", securityUniversal.Category);
        Assert.Equal("Universal", securityUniversal.Scope);

        var distributionGlobal = GroupTypeParser.Classify(GroupTypeParser.Global);
        Assert.Equal("Distribution", distributionGlobal.Category);
        Assert.Equal("Global", distributionGlobal.Scope);

        var domainLocal = GroupTypeParser.Classify(GroupTypeParser.SecurityEnabled | GroupTypeParser.DomainLocal);
        Assert.Equal("Domain local", domainLocal.Scope);
    }

    [Fact]
    public void Mutations_keep_secrets_out_of_string_values()
    {
        const string secret = "Sup3rSecret!";
        var reset = AccountMutations.ResetPassword(secret, mustChangeAtNextLogon: true);
        Assert.Equal("unicodePwd", reset[0].Name);
        Assert.Equal(UnicodePassword.Encode(secret), reset[0].BinaryValues[0]);
        Assert.Empty(reset[0].StringValues);
        Assert.DoesNotContain(reset.SelectMany(m => m.StringValues), v => v.Contains(secret, StringComparison.Ordinal));
        Assert.Equal("0", reset[1].StringValues[0]);

        var computer = AccountMutations.ResetComputerAccount("CLIENT01$");
        Assert.Equal(UnicodePassword.Encode("client01"), computer[0].BinaryValues[0]);
        Assert.DoesNotContain(computer[0].StringValues, v => v.Contains("client01", StringComparison.Ordinal));
        Assert.Contains("not recorded", AccountMutations.ResetComputerDetail(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Enable_and_membership_mods()
    {
        var enabled = AccountMutations.SetEnabled(AccountFlags.NormalAccount | AccountFlags.AccountDisable, enabled: true);
        Assert.Equal(AccountFlags.NormalAccount.ToString(), enabled.StringValues[0]);
        var unlock = AccountMutations.Unlock();
        Assert.Equal("lockoutTime", unlock[0].Name);
        Assert.Equal("0", unlock[0].StringValues[0]);
        Assert.Equal(ModOp.Add, AccountMutations.AddMember("CN=Alice,DC=contoso,DC=com").Operation);
        Assert.Equal(ModOp.Delete, AccountMutations.RemoveMember("CN=Alice,DC=contoso,DC=com").Operation);
        Assert.Equal("0", AccountMutations.ForcePasswordChange()[0].StringValues[0]);
    }

    [Fact]
    public void Generalized_time_and_filetime_roundtrip()
    {
        var parsed = AdTime.ParseGeneralizedTime("20260115130500.0Z");
        Assert.Equal(new DateTimeOffset(2026, 1, 15, 13, 5, 0, TimeSpan.Zero), parsed);
        var file = AdTime.ToFileTimeUtc(parsed!.Value);
        Assert.Equal(parsed.Value, AdTime.ToDateTimeOffset(file));
        Assert.Null(AdTime.ToDateTimeOffset(0));
        Assert.Null(AdTime.ToDateTimeOffset(AdTime.NeverFileTime));
    }
}
