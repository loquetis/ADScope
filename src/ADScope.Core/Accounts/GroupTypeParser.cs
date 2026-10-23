namespace ADScope.Core.Accounts;

public readonly record struct GroupClassification(string Category, string Scope);

public static class GroupTypeParser
{
    public const int SecurityEnabled = unchecked((int)0x8000_0000);
    public const int Global = 0x2;
    public const int DomainLocal = 0x4;
    public const int Universal = 0x8;

    public static GroupClassification Classify(int groupType)
    {
        var category = (groupType & SecurityEnabled) != 0 ? "Security" : "Distribution";
        var scope = (groupType & Universal) != 0 ? "Universal"
            : (groupType & DomainLocal) != 0 ? "Domain local"
            : (groupType & Global) != 0 ? "Global"
            : "Unknown";
        return new GroupClassification(category, scope);
    }
}
