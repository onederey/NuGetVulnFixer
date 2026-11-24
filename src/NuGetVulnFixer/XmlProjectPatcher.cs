using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace NuGetVulnFixer;

public sealed class FileSnapshotManager
{
    private readonly Dictionary<string, byte[]> _originalContents = new(StringComparer.OrdinalIgnoreCase);

    public void Capture(IEnumerable<string> filePaths)
    {
        foreach (var path in filePaths)
        {
            if (File.Exists(path) && !_originalContents.ContainsKey(path))
            {
                _originalContents[path] = File.ReadAllBytes(path);
            }
        }
    }

    public void Rollback(IEnumerable<string> filePaths)
    {
        foreach (var path in filePaths)
        {
            if (_originalContents.TryGetValue(path, out var originalBytes))
            {
                File.WriteAllBytes(path, originalBytes);
            }
        }
    }

    public IReadOnlyList<string> GetModifiedFiles(IEnumerable<string> filePaths)
    {
        var modified = new List<string>();
        foreach (var path in filePaths)
        {
            if (File.Exists(path) && _originalContents.TryGetValue(path, out var originalBytes))
            {
                var currentBytes = File.ReadAllBytes(path);
                if (!originalBytes.AsSpan().SequenceEqual(currentBytes))
                {
                    modified.Add(path);
                }
            }
        }
        return modified;
    }
}

public sealed class XmlProjectPatcher
{
    public bool UpdateOrAddPackageVersion(string propsPath, string packageId, string newVersion)
    {
        var (doc, eol, hasBom) = LoadPreservingWhitespace(propsPath);
        var existing = doc.Descendants()
            .FirstOrDefault(e => e.Name.LocalName.Equals("PackageVersion", StringComparison.OrdinalIgnoreCase) &&
                                 (string.Equals(GetAttribute(e, "Include")?.Value, packageId, StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(GetAttribute(e, "Update")?.Value, packageId, StringComparison.OrdinalIgnoreCase)));

        if (existing != null)
        {
            var versionAttr = GetAttribute(existing, "Version");
            if (versionAttr != null)
            {
                versionAttr.Value = newVersion;
            }
            else
            {
                var versionElem = existing.Elements().FirstOrDefault(c => c.Name.LocalName.Equals("Version", StringComparison.OrdinalIgnoreCase));
                if (versionElem != null)
                {
                    versionElem.Value = newVersion;
                }
                else
                {
                    existing.SetAttributeValue("Version", newVersion);
                }
            }
        }
        else
        {
            var targetItemGroup = doc.Descendants()
                .Where(e => e.Name.LocalName.Equals("ItemGroup", StringComparison.OrdinalIgnoreCase) &&
                            GetAttribute(e, "Condition") == null)
                .FirstOrDefault(e => e.Elements().Any(c => c.Name.LocalName.Equals("PackageVersion", StringComparison.OrdinalIgnoreCase)))
                ?? doc.Descendants()
                    .FirstOrDefault(e => e.Name.LocalName.Equals("ItemGroup", StringComparison.OrdinalIgnoreCase) &&
                                         GetAttribute(e, "Condition") == null)
                ?? doc.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("ItemGroup", StringComparison.OrdinalIgnoreCase));

            var root = doc.Root ?? throw new InvalidOperationException($"Invalid XML root in {propsPath}");
            var ns = root.Name.Namespace;

            if (targetItemGroup == null)
            {
                var projectIndent = GetIndentBefore(root.Elements().FirstOrDefault()) ?? "  ";
                targetItemGroup = new XElement(ns + "ItemGroup");
                InsertElementWithIndent(root, targetItemGroup, projectIndent, eol);
            }

            var newElement = new XElement(ns + "PackageVersion",
                new XAttribute("Include", packageId),
                new XAttribute("Version", newVersion));

            InsertIntoItemGroup(targetItemGroup, newElement, eol);
        }

        SavePreservingFormatting(doc, propsPath, eol, hasBom);
        return true;
    }

    public bool EnsureCentralTransitivePinning(string propsPath)
    {
        var (doc, eol, hasBom) = LoadPreservingWhitespace(propsPath);
        var existingPinning = doc.Descendants()
            .FirstOrDefault(e => e.Name.LocalName.Equals("CentralPackageTransitivePinningEnabled", StringComparison.OrdinalIgnoreCase));

        if (existingPinning != null)
        {
            if (string.Equals(existingPinning.Value.Trim(), "true", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            existingPinning.Value = "true";
        }
        else
        {
            var propertyGroup = doc.Descendants()
                .FirstOrDefault(e => e.Name.LocalName.Equals("PropertyGroup", StringComparison.OrdinalIgnoreCase) &&
                                     e.Elements().Any(c => c.Name.LocalName.Equals("ManagePackageVersionsCentrally", StringComparison.OrdinalIgnoreCase)))
                ?? doc.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("PropertyGroup", StringComparison.OrdinalIgnoreCase));

            var root = doc.Root ?? throw new InvalidOperationException($"Invalid XML root in {propsPath}");
            var ns = root.Name.Namespace;

            if (propertyGroup == null)
            {
                var projectIndent = GetIndentBefore(root.Elements().FirstOrDefault()) ?? "  ";
                propertyGroup = new XElement(ns + "PropertyGroup");
                InsertElementWithIndent(root, propertyGroup, projectIndent, eol);
            }

            var newElement = new XElement(ns + "CentralPackageTransitivePinningEnabled", "true");
            InsertIntoPropertyGroup(propertyGroup, newElement, eol);
        }

        SavePreservingFormatting(doc, propsPath, eol, hasBom);
        return true;
    }

    public bool UpdateOrAddPackageReference(string csprojPath, string packageId, string newVersion)
    {
        var (doc, eol, hasBom) = LoadPreservingWhitespace(csprojPath);
        var existing = doc.Descendants()
            .FirstOrDefault(e => e.Name.LocalName.Equals("PackageReference", StringComparison.OrdinalIgnoreCase) &&
                                 (string.Equals(GetAttribute(e, "Include")?.Value, packageId, StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(GetAttribute(e, "Update")?.Value, packageId, StringComparison.OrdinalIgnoreCase)));

        if (existing != null)
        {
            var versionAttr = GetAttribute(existing, "Version");
            if (versionAttr != null)
            {
                versionAttr.Value = newVersion;
            }
            else
            {
                var versionElem = existing.Elements().FirstOrDefault(c => c.Name.LocalName.Equals("Version", StringComparison.OrdinalIgnoreCase));
                if (versionElem != null)
                {
                    versionElem.Value = newVersion;
                }
                else
                {
                    existing.SetAttributeValue("Version", newVersion);
                }
            }
        }
        else
        {
            var targetItemGroup = doc.Descendants()
                .Where(e => e.Name.LocalName.Equals("ItemGroup", StringComparison.OrdinalIgnoreCase) &&
                            GetAttribute(e, "Condition") == null)
                .FirstOrDefault(e => e.Elements().Any(c => c.Name.LocalName.Equals("PackageReference", StringComparison.OrdinalIgnoreCase)))
                ?? doc.Descendants()
                    .FirstOrDefault(e => e.Name.LocalName.Equals("ItemGroup", StringComparison.OrdinalIgnoreCase) &&
                                         GetAttribute(e, "Condition") == null)
                ?? doc.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals("ItemGroup", StringComparison.OrdinalIgnoreCase));

            var root = doc.Root ?? throw new InvalidOperationException($"Invalid XML root in {csprojPath}");
            var ns = root.Name.Namespace;

            if (targetItemGroup == null)
            {
                var projectIndent = GetIndentBefore(root.Elements().FirstOrDefault()) ?? "  ";
                targetItemGroup = new XElement(ns + "ItemGroup");
                InsertElementWithIndent(root, targetItemGroup, projectIndent, eol);
            }

            var newElement = new XElement(ns + "PackageReference",
                new XAttribute("Include", packageId),
                new XAttribute("Version", newVersion));

            InsertIntoItemGroup(targetItemGroup, newElement, eol);
        }

        SavePreservingFormatting(doc, csprojPath, eol, hasBom);
        return true;
    }

    public static (XDocument Document, string Eol, bool HasBom) LoadPreservingWhitespace(string path)
    {
        var bytes = File.ReadAllBytes(path);
        bool hasBom = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF;
        var text = Encoding.UTF8.GetString(hasBom ? bytes[3..] : bytes);
        var eol = text.Contains("\r\n") ? "\r\n" : "\n";
        using var reader = new StringReader(text);
        var doc = XDocument.Load(reader, LoadOptions.PreserveWhitespace);
        return (doc, eol, hasBom);
    }

    public static void SavePreservingFormatting(XDocument doc, string path, string eol, bool hasBom = false)
    {
        var settings = new XmlWriterSettings
        {
            OmitXmlDeclaration = doc.Declaration == null,
            NewLineChars = eol,
            Indent = false,
            Encoding = new UTF8Encoding(hasBom)
        };
        using var writer = XmlWriter.Create(path, settings);
        doc.Save(writer);
    }

    public static XAttribute? GetAttribute(XElement elem, string attributeName)
    {
        return elem.Attributes().FirstOrDefault(a => a.Name.LocalName.Equals(attributeName, StringComparison.OrdinalIgnoreCase));
    }

    private static void InsertIntoItemGroup(XElement itemGroup, XElement newElement, string eol)
    {
        var lastChild = itemGroup.Elements().LastOrDefault();
        if (lastChild != null)
        {
            var indent = GetIndentBefore(lastChild) ?? "    ";
            lastChild.AddAfterSelf(new XText(eol + indent), newElement);
        }
        else
        {
            var parentIndent = GetIndentBefore(itemGroup) ?? "  ";
            var childIndent = parentIndent + "  ";
            itemGroup.Add(new XText(eol + childIndent), newElement, new XText(eol + parentIndent));
        }
    }

    private static void InsertIntoPropertyGroup(XElement propertyGroup, XElement newElement, string eol)
    {
        var lastChild = propertyGroup.Elements().LastOrDefault();
        if (lastChild != null)
        {
            var indent = GetIndentBefore(lastChild) ?? "    ";
            lastChild.AddAfterSelf(new XText(eol + indent), newElement);
        }
        else
        {
            var parentIndent = GetIndentBefore(propertyGroup) ?? "  ";
            var childIndent = parentIndent + "  ";
            propertyGroup.Add(new XText(eol + childIndent), newElement, new XText(eol + parentIndent));
        }
    }

    private static void InsertElementWithIndent(XElement parent, XElement newElement, string indent, string eol)
    {
        var lastElement = parent.Elements().LastOrDefault();
        if (lastElement != null)
        {
            lastElement.AddAfterSelf(new XText(eol + eol + indent), newElement);
        }
        else
        {
            parent.Add(new XText(eol + indent), newElement, new XText(eol));
        }
    }

    private static string? GetIndentBefore(XElement? element)
    {
        if (element?.PreviousNode is XText text)
        {
            var lastNewLine = text.Value.LastIndexOf('\n');
            if (lastNewLine >= 0)
            {
                return text.Value[(lastNewLine + 1)..];
            }
            return text.Value;
        }
        return null;
    }
}
