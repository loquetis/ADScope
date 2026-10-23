using ADScope.Core.Models;

namespace ADScope.Core.Recent;

public sealed record RecentObject(string DistinguishedName, string DisplayName, DirectoryObjectKind Kind, DateTimeOffset ViewedUtc);

public sealed class RecentObjectStore
{
    private readonly List<RecentObject> _items = new();

    public RecentObjectStore(int capacity = 20)
    {
        if (capacity < 1)
            throw new ArgumentOutOfRangeException(nameof(capacity));
        Capacity = capacity;
    }

    public int Capacity { get; }
    public IReadOnlyList<RecentObject> Items => _items;

    public void Touch(RecentObject item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (string.IsNullOrWhiteSpace(item.DistinguishedName))
            throw new ArgumentException("Distinguished name is required.", nameof(item));

        _items.RemoveAll(x => x.DistinguishedName.Equals(item.DistinguishedName, StringComparison.OrdinalIgnoreCase));
        _items.Insert(0, item);
        if (_items.Count > Capacity)
            _items.RemoveRange(Capacity, _items.Count - Capacity);
    }

    public void ReplaceAll(IEnumerable<RecentObject> items)
    {
        _items.Clear();
        foreach (var item in items.Take(Capacity))
            _items.Add(item);
    }
}
