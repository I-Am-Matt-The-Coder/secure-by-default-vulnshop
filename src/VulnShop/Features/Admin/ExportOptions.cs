namespace VulnShop.Features.Admin;

/// <summary>
/// Where an export writes its files. The setter creates the folder, so callers never forget to.
/// A harmless convenience, until chapter 9: any deserializer that lets the payload choose the type
/// can create this object and run that setter with a path chosen by the attacker. That makes it a gadget.
/// </summary>
public sealed class ExportOptions
{
    private string _directory = "";

    public string Directory
    {
        get => _directory;
        set
        {
            System.IO.Directory.CreateDirectory(value);
            _directory = value;
        }
    }
}
