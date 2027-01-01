// New public validation adapter: official SDK APIs, fixed references, no build of submitted code.
using System.Collections.Immutable;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using NuGet.Packaging;
using NuGet.ProjectModel;
var mode=args[0];var file=args[1];var bytes=File.ReadAllBytes(file);
if(bytes.Length>8*1024*1024)throw new ArgumentException("size");
var hash=Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
object info;
if(mode=="package"){
 using var reader=new PackageArchiveReader(file);
 var identity=reader.GetIdentity();
 info=new{engine="NuGet.Packaging",engineVersion=typeof(PackageArchiveReader).Assembly.GetName().Version!.ToString(),inputSha256=hash,name=identity.Id,version=identity.Version.ToNormalizedString(),dependencies=reader.GetPackageDependencies().SelectMany(g=>g.Packages.Select(d=>new{name=d.Id,range=d.VersionRange.ToString(),framework=g.TargetFramework.GetShortFolderName()})).ToArray()};
}else if(mode=="assets"){
 var assets=new LockFileFormat().Read(file);
 if(assets.Targets.Count==0)throw new InvalidOperationException("no targets");
 info=new{engine="NuGet.ProjectModel",engineVersion=typeof(LockFileFormat).Assembly.GetName().Version!.ToString(),inputSha256=hash,records=assets.Targets.SelectMany(t=>t.Libraries.Select(l=>new{name=l.Name,version=l.Version?.ToNormalizedString()??"",kind=l.Type,framework=t.TargetFramework.GetShortFolderName(),runtime=t.RuntimeIdentifier,dependencies=l.Dependencies.Select(d=>new{name=d.Id,range=d.VersionRange.ToString()}).ToArray()})).ToArray()};
}else if(mode=="csharp"){
 var syntax=CSharpSyntaxTree.ParseText(File.ReadAllText(file),path:"input.cs");
 var refs=((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator).Select(x=>MetadataReference.CreateFromFile(x));
 var opts=new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary,nullableContextOptions:NullableContextOptions.Enable).WithSpecificDiagnosticOptions(ImmutableDictionary<string,ReportDiagnostic>.Empty.Add("CA1822",ReportDiagnostic.Warn));
 var compilation=CSharpCompilation.Create("LocalProof",new[]{syntax},refs,opts);
 var sdkNames=new[]{"Microsoft.CodeAnalysis.NetAnalyzers.dll","Microsoft.CodeAnalysis.CSharp.NetAnalyzers.dll"};
 var analyzers=sdkNames.SelectMany(n=>new AnalyzerFileReference(Path.Combine(AppContext.BaseDirectory,n),new TrustedLoader()).GetAnalyzers(LanguageNames.CSharp)).ToImmutableArray();
 using var ct=new CancellationTokenSource(TimeSpan.FromSeconds(30));
 var diagnostics=await compilation.WithAnalyzers(analyzers).GetAllDiagnosticsAsync(ct.Token);
 if(analyzers.IsEmpty||diagnostics.Any(d=>d.Id is "AD0001" or "AD0002" or "CS8032"))throw new InvalidOperationException("incomplete");
 info=new{engine="Roslyn",engineVersion=typeof(CSharpCompilation).Assembly.GetName().Version!.ToString(),inputSha256=hash,analyzerCount=analyzers.Length,configuration="single source; trusted runtime references; nullable and SDK analyzers",diagnostics=diagnostics.Where(d=>d.Severity!=DiagnosticSeverity.Hidden).Select(d=>new{id=d.Id,line=d.Location.IsInSource?d.Location.GetLineSpan().StartLinePosition.Line+1:0,severity=d.Severity.ToString(),message=d.GetMessage(System.Globalization.CultureInfo.InvariantCulture)}).ToArray()};
}else throw new ArgumentException("mode");
Console.WriteLine(JsonSerializer.Serialize(info));
sealed class TrustedLoader:IAnalyzerAssemblyLoader{
 public void AddDependencyLocation(string fullPath){}
 public Assembly LoadFromPath(string fullPath){
  var p=Path.GetFullPath(fullPath);
  if(Path.GetDirectoryName(p)!=Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory)||Path.GetFileName(p) is not ("Microsoft.CodeAnalysis.NetAnalyzers.dll" or "Microsoft.CodeAnalysis.CSharp.NetAnalyzers.dll"))throw new InvalidOperationException("analyzer path");
  return System.Runtime.Loader.AssemblyLoadContext.Default.LoadFromAssemblyPath(p);
 }
}
