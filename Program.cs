namespace Watchtower;

internal static partial class Program
{
    [STAThread]
    static void Main(string[] args) => RunDesktop(args);
    static partial void RunDesktop(string[] args);
}
