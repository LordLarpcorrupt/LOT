using System.Globalization;
using System.Text;

namespace LuaObfuscationTech;

internal static class LuraphCompat {
    // Expand source-line markers before anti-environment probes are prepended.
    // Token-aware replacement avoids changing strings and comments.
    internal static string RewriteLineMarkers(string source) {
        var tokens=Lex.Scan(source);
        var markers=tokens.Where((t,index)=>t.Kind=="id" && (t.Text is "LPH_LINE" or "LOT_LINE" or "lot_line") &&
            !(index>0 && (tokens[index-1].Text is "." or ":")) &&
            !(index+1<tokens.Count && tokens[index+1].Text=="=")).ToArray();
        if(markers.Length==0)return source;
        var builder=new StringBuilder(source.Length+markers.Length*3);
        int previous=0, currentLine=1, scan=0;
        foreach(var t in markers) {
            builder.Append(source,previous,t.Position-previous);
            // Incrementally count the lines in the ORIGINAL file, not the tamper prefix.
            for(;scan<t.Position;scan++)if(source[scan]=='\n')currentLine++;
            builder.Append(currentLine.ToString(CultureInfo.InvariantCulture));
            previous=t.Position+t.Text.Length;
        }
        builder.Append(source,previous,source.Length-previous);
        return builder.ToString();
    }
}
