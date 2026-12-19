using System.Text;

namespace Watchtower;

// Never truncate a predictable .tmp file from an earlier process. Keep source
// and destination on the same volume so a completed update is a single rename.
internal static class LocalFile
{
    internal static void Write(string path,string content)
    {
        string temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        var output=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None);
        try
        {
            using(output)
            {
                output.Write(Encoding.UTF8.GetBytes(content));
                output.Flush(true);
            }
            File.Move(temp,path,true);
        }
        catch
        {
            try { File.Delete(temp); }
            catch(Exception e) when(e is IOException or UnauthorizedAccessException) { }
            throw;
        }
    }
    internal static string Read(string path,int max)
    {
        using var stream=File.OpenRead(path);
        if(stream.Length>max)throw new InvalidDataException("Unexpected file size for "+Path.GetFileName(path));
        using var reader=new StreamReader(stream,Encoding.UTF8);
        return reader.ReadToEnd();
    }
}
