// Secure Personal Password Vault - security core.
// In-memory list and search index over the non-secret summary fields (title, username, website,
// category name, tags, description). Holds no passwords, notes or protected fields: the same
// data the list already shows. Lives only while the vault is unlocked; Clear() on lock.
//
// Why compiled: at 10,000 credentials, building list rows and filtering in PowerShell took
// seconds at unlock and about 2.5 s per keystroke. Here both take milliseconds.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;

namespace PasswordVault.Core
{
    /// <summary>One row of the credential list (read-only, for WPF binding).</summary>
    public sealed class CredentialView
    {
        public string IdHex { get; internal set; } = string.Empty;
        public string Title { get; internal set; } = string.Empty;
        public string Username { get; internal set; } = string.Empty;
        public string Url { get; internal set; } = string.Empty;
        public string Type { get; internal set; } = string.Empty;
        public string TypeLabel { get; internal set; } = string.Empty;
        public string Category { get; internal set; } = string.Empty;
        public string CategoryIdHex { get; internal set; } = string.Empty;
        public string Tags { get; internal set; } = string.Empty;
        public string Description { get; internal set; } = string.Empty;
        public bool Favorite { get; internal set; }
        public string FavoriteGlyph => Favorite ? "" : string.Empty;
        public DateTime ModifiedUtc { get; internal set; }
        public string Modified => Damaged ? string.Empty : ModifiedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        public bool Damaged { get; internal set; }
        internal string Haystack = string.Empty;   // fields joined with '\n'; matched case-insensitively
        internal CredentialSummary Source;
        public override string ToString() => "CredentialView";
    }

    public sealed class CredentialIndex
    {
        public const string DamagedTitle = "(damaged entry: failed its integrity check)";
        private readonly Dictionary<string, CredentialView> _views = new Dictionary<string, CredentialView>(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _categories = new Dictionary<string, string>(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _typeLabels = new Dictionary<string, string>(StringComparer.Ordinal);
        private static readonly CompareInfo Compare = CultureInfo.InvariantCulture.CompareInfo;

        public int Count => _views.Count;

        public int FavoriteCount { get { int n = 0; foreach (var v in _views.Values) if (v.Favorite) n++; return n; } }

        public int DamagedCount { get { int n = 0; foreach (var v in _views.Values) if (v.Damaged) n++; return n; } }

        /// <summary>Display names for credential types (enum name to label).</summary>
        public void SetTypeLabels(IDictionary labels)
        {
            _typeLabels.Clear();
            if (labels == null) return;
            foreach (DictionaryEntry e in labels) _typeLabels[Convert.ToString(e.Key, CultureInfo.InvariantCulture)] = Convert.ToString(e.Value, CultureInfo.InvariantCulture);
        }

        /// <summary>Replaces the category id (hex) to name map and refreshes every row. Damaged categories: pass an empty name.</summary>
        public void SetCategories(IDictionary idToName)
        {
            _categories.Clear();
            if (idToName != null)
                foreach (DictionaryEntry e in idToName) _categories[Convert.ToString(e.Key, CultureInfo.InvariantCulture)] = Convert.ToString(e.Value, CultureInfo.InvariantCulture) ?? string.Empty;
            foreach (var v in _views.Values) if (!v.Damaged) Fill(v, v.Source, v.CategoryIdHex);
        }

        /// <summary>Adds or replaces one credential's row from its decrypted summary.</summary>
        public CredentialView Upsert(string id, CredentialSummary summary, string categoryIdHex)
        {
            if (string.IsNullOrEmpty(id)) throw new ArgumentNullException(nameof(id));
            if (summary == null) throw new ArgumentNullException(nameof(summary));
            var v = new CredentialView { IdHex = id };
            Fill(v, summary, categoryIdHex ?? string.Empty);
            _views[id] = v;
            return v;
        }

        /// <summary>Adds a row for a record that failed authentication. It shows no data and matches only an empty search.</summary>
        public CredentialView UpsertDamaged(string id, string categoryIdHex)
        {
            if (string.IsNullOrEmpty(id)) throw new ArgumentNullException(nameof(id));
            var v = new CredentialView { IdHex = id, Title = DamagedTitle, CategoryIdHex = categoryIdHex ?? string.Empty, Damaged = true, ModifiedUtc = DateTime.MinValue };
            _views[id] = v;
            return v;
        }

        private void Fill(CredentialView v, CredentialSummary s, string categoryIdHex)
        {
            string type = s.Type.ToString();
            string label;
            if (s.Type == CredentialType.Custom && !string.IsNullOrEmpty(s.CustomTypeName)) label = s.CustomTypeName;
            else if (!_typeLabels.TryGetValue(type, out label)) label = type;
            _categories.TryGetValue(categoryIdHex, out var category);

            v.Source = s;
            v.Title = s.Title ?? string.Empty;
            v.Username = s.Username ?? string.Empty;
            v.Url = s.Url ?? string.Empty;
            v.Type = type;
            v.TypeLabel = label;
            v.Category = category ?? string.Empty;
            v.CategoryIdHex = categoryIdHex;
            v.Tags = s.Tags == null ? string.Empty : string.Join(", ", s.Tags);
            v.Description = s.Description ?? string.Empty;
            v.Favorite = s.Favorite;
            v.ModifiedUtc = s.ModifiedUtc;
            v.Haystack = string.Join("\n", v.Title, v.Username, v.Url, v.Category, v.Tags, v.Description);
        }

        public bool Remove(string id) => id != null && _views.Remove(id);

        public CredentialView Get(string id) => id != null && _views.TryGetValue(id, out var v) ? v : null;

        public void Clear()
        {
            _views.Clear();
            _categories.Clear();
        }

        /// <summary>
        /// Rows matching every whitespace-separated term (case-insensitive substring of title,
        /// username, website, category, tags or description), optionally limited to a category or
        /// to favourites, sorted by title (A to Z) or by modified date.
        /// </summary>
        public CredentialView[] QueryViews(string search, string categoryId, bool favoritesOnly, bool sortByModified, bool descending)
        {
            var terms = (search ?? string.Empty).Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
            var hits = new List<CredentialView>(_views.Count);
            foreach (var v in _views.Values)
            {
                if (favoritesOnly && !v.Favorite) continue;
                if (!string.IsNullOrEmpty(categoryId) && !string.Equals(v.CategoryIdHex, categoryId, StringComparison.Ordinal)) continue;
                bool ok = true;
                foreach (var t in terms)
                {
                    if (v.Haystack.IndexOf(t, StringComparison.OrdinalIgnoreCase) < 0) { ok = false; break; }
                }
                if (ok) hits.Add(v);
            }

            Comparison<CredentialView> cmp;
            if (sortByModified) cmp = (a, b) => a.ModifiedUtc.CompareTo(b.ModifiedUtc);
            else cmp = (a, b) => Compare.Compare(a.Title, b.Title, CompareOptions.IgnoreCase);
            hits.Sort((a, b) =>
            {
                int c = cmp(a, b);
                if (c == 0) c = string.CompareOrdinal(a.IdHex, b.IdHex);   // deterministic order
                return descending ? -c : c;
            });
            return hits.ToArray();
        }

        /// <summary>IDs only, in the same order as <see cref="QueryViews"/>.</summary>
        public string[] Query(string search, string categoryId, bool favoritesOnly, bool sortByModified, bool descending)
        {
            var views = QueryViews(search, categoryId, favoritesOnly, sortByModified, descending);
            var ids = new string[views.Length];
            for (int i = 0; i < views.Length; i++) ids[i] = views[i].IdHex;
            return ids;
        }
    }
}
