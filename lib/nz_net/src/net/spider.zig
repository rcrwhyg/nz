//! Web spider 配置能力（工具 137，以及后续 138/211/212）。
//!
//! 对照 netwox `modules/webspider/webspidercf.c` 与 `modules/conffile.c`：
//! 样例配置逐字包含帮助头、基础变量、ACL 示例块与 MIME 映射表。

const std = @import("std");

/// spider 配置。
pub const SpiderConfig = struct {
    /// 生成工具 138 使用的样例配置文本；调用方负责释放返回值。
    pub fn writeSample(allocator: std.mem.Allocator) error{OutOfMemory}![]u8 {
        return allocator.dupe(u8, sample_text);
    }
};

const sample_text =
    \\#The format of this file is :
    \\# # comment
    \\# variablename=value
    \\# variablename="value"
    \\# variablename=" \\ \""
    \\
    \\# Variable localrootdir contains directory name where files have to be saved
    \\localrootdir = "mydir"
    \\
    \\# Variable urltodownload contains url to download
    \\urltodownload = "http://www.example.com/dir/page.html"
    \\
    \\# Variables proxyuser, proxypass, proxyhost, proxyport contains proxy
    \\# information (comment it if you do not have a proxy)
    \\#proxyhost = "proxy.example.com"
    \\#proxyport = 8080
    \\#proxyuser = "joe"
    \\#proxypass = "mypwd"
    \\
    \\# Variable maxrecursion contains maximum recursion level
    \\# (0 means no limit)
    \\maxrecursion = 0
    \\
    \\# Variable maxthreads contains maximum number of threads to use
    \\# (recommended : forlocalsite=1, forremotesite=5)
    \\maxthreads = 5
    \\
    \\# Variable millisleep contains time to wait between each download
    \\# (recommended : 1000)
    \\millisleep = 0
    \\
    \\# This block defines ACL for urls, expressed as regular expressions. Syntax
    \\# can be very complex (read rulesfile.h). Starting chain is 1. Comment this
    \\# part to allow everything. ACL definition is enclosed between acl=begin
    \\# and acl=end
    \\acl = "begin"
    \\# First example (only accept /dir subdirectory):
    \\#  defaulttarget = "reject"
    \\#  chainnumber = 1
    \\#  chaindefaulttarget = "reject"
    \\#  ruletarget = "accept"
    \\#  rule = "^http://www\\.example\\.com/dir/"
    \\# Second example (only accept /dir and /mydir subdirectories):
    \\#  defaulttarget = "reject"
    \\#  chainnumber = 1
    \\#  chaindefaulttarget = "reject"
    \\#  ruletarget = "accept"
    \\#  rule = "^http://www\\.example\\.com/dir/"
    \\#  ruletarget = "accept"
    \\#  rule = "^http://www\\.example\\.com/mydir/"
    \\# Third example (subdirectory /dir except privatedir and mp3):
    \\#  defaulttarget = "reject"
    \\#  chainnumber = 1
    \\#  chaindefaulttarget = "return"
    \\#  ruletarget = "jump 2"
    \\#  rule = "^http://www\\.example\\.com/dir/"
    \\#  ruletarget = "jump 2"
    \\#  rule = "^http://1.2.3.4/dir/"
    \\#  chainnumber = 2
    \\#  chaindefaulttarget = "accept"
    \\#  ruletarget = "reject"
    \\#  rule = "/privatedir/"
    \\#  ruletarget = "reject"
    \\#  rule = "\\.mp3$"
    \\acl = "end"
    \\
    \\# Variable getimage indicates if we want to download
    \\# images (0=no, 1=yes)
    \\getimage = 1
    \\
    \\# Variable getmultimedia indicates if we want to download
    \\# multimedia documents (0=no, 1=yes)
    \\getmultimedia = 1
    \\
    \\# Variable getcode indicates if we want to download
    \\# script code (0=no, 1=yes)
    \\getcode = 1
    \\
    \\# Variable linkconversion indicates how to convert links in files after
    \\# downloading (0: no conversion, 1: point links not downloaded to the
    \\# web location)
    \\linkconversion = 1
    \\
    \\# Variable useragent contains the name of User-Agent
    \\useragent = "Mozilla/4.79"
    \\
    \\# Variable loglevel indicates how to log events on
    \\# stdout (0:none ; 1:normal ; 2:'...' ; 3:threadnumber%10 ; 4:scale ;
    \\# 5:fraction)
    \\loglevel = 1
    \\
    \\# Variable ftppassive indicates if use passive FTP (instead of active FTP)
    \\ftppassive = 1
    \\
    \\# Variable timeoutms indicates timeout in milli-seconds
    \\timeoutms = 30000
    \\
    \\# This block, between begin and end, defines MIME types and their
    \\# allowed extensions.
    \\mimetypes = "begin"
    \\  application/mac-binhex40 = "hqx"
    \\  application/macbinary = "bin"
    \\  application/msexcel = "xls"
    \\  application/msword = "doc"
    \\  application/octet-stream = "dat,bin,cab,core,class,com,dll,dms,exe,jar,lha,lzh,o,rar,so,z,gz"
    \\  application/ogg = "ogg"
    \\  application/pdf = "pdf"
    \\  application/postscript = "ai,eps,ps"
    \\  application/rdf+xml = "rdf"
    \\  application/rtf = "rtf"
    \\  application/stuffit = "sit"
    \\  application/vnd.mozilla.xul+xml = "xul"
    \\  application/vnd.ms-excel = "xls"
    \\  application/vnd.ms-powerpoint = "ppt"
    \\  application/x-arj-compressed = "arj"
    \\  application/x-compress = "z"
    \\  application/x-csh = "csh"
    \\  application/x-deflate = "zlib"
    \\  application/x-dvi = "dvi"
    \\  application/x-hdf = "hdf"
    \\  application/x-gzip = "gz,tgz,tar.gz"
    \\  application/x-javascript = "js"
    \\  application/x-latex = "latex"
    \\  application/x-lha-compressed = "lha,lzh"
    \\  application/x-mif = "mif"
    \\  application/x-rpm = "rpm"
    \\  application/x-rtf = "rtf"
    \\  application/x-sh = "sh"
    \\  application/x-shar = "shar"
    \\  application/x-shockwave-flash = "swf"
    \\  application/x-tar = "tar,tgz"
    \\  application/x-tcl = "tcl"
    \\  application/x-tex = "tex"
    \\  application/x-texinfo = "texinfo,texi"
    \\  application/x-troff = "t,tr,roff"
    \\  application/x-troff-man = "man"
    \\  application/x-troff-me = "me"
    \\  application/x-troff-ms = "ms"
    \\  application/x-ustar = "ustar"
    \\  application/x-zip-compressed = "zip"
    \\  application/xhtml+xml = "xhtml,xht"
    \\  application/xml = "xml,xsl"
    \\  application/xml-dtd = "dtd"
    \\  application/xslt+xml = "xslt"
    \\  application/zip = "zip"
    \\  audio/basic = "au,snd,mp2,mp3"
    \\  audio/midi = "mid,midi,kar"
    \\  audio/mpeg = "mpga,mp2,mp3"
    \\  audio/x-aiff = "aif,aiff,aifc"
    \\  audio/x-mpegurl = "m3u"
    \\  audio/x-pn-realaudio = "ram,rm"
    \\  audio/x-pn-realaudio-plugin = "rpm"
    \\  audio/x-realaudio = "ra"
    \\  audio/x-wav = "wav"
    \\  image/bmp = "bmp"
    \\  image/cmu-raster = "ras"
    \\  image/gif = "gif"
    \\  image/jpeg = "jpeg,jpg,jpe"
    \\  image/png = "png"
    \\  image/svg+xml = "svg"
    \\  image/tiff = "tiff,tif"
    \\  image/x-icon = "ico"
    \\  image/x-portable-anymap = "pnm"
    \\  image/x-portable-bitmap = "pbm"
    \\  image/x-portable-graymap = "pgm"
    \\  image/x-portable-pixmap = "ppm"
    \\  image/x-rgb = "rgb"
    \\  image/x-xbitmap = "xbm"
    \\  image/x-xpixmap = "xpm"
    \\  image/x-xwindowdump = "xwd"
    \\  model/vrml = "wrl,vrml"
    \\  text/css = "css"
    \\  text/html = "html,htm"
    \\  text/plain = "txt,asc,asm,bas,bat,c,cc,conf,cpp,diff,eml,expect,f90,h,hh,java,log,make,nasl,patch,pas,pl,pm,py,ruby,s,sql,vb,vbs"
    \\  text/rtf = "rtf"
    \\  text/sgml = "sgml,sgm"
    \\  text/tab-separated-values = "tsv"
    \\  text/xml = "xml"
    \\  video/mpeg = "mpeg,mpg,mpe"
    \\  video/quicktime = "qt,mov"
    \\  video/x-msvideo = "avi"
    \\  video/x-sgi-movie = "movie"
    \\  www/mime = "mime"
    \\# The 'none' value is special: it defines a list of allowed extensions if
    \\# the HTTP server does not set a Content-Type header.
    \\  none = "dat,zip,tar.gz"
    \\mimetypes = "end"
    \\
    \\# Variable mimetypeswarn indicates if a warning is displayed when a
    \\# MIME type error occurs.
    \\mimetypeswarn = 1
    \\
    \\# Variable deletedextensions contains a list a extensions without a real
    \\# meaning. They are suggested when mimetypeswarn is on.
    \\deletedextensions = "asp,cgi,php,php3,phtml"
    \\
    \\
;

// spec `spider_cf_write_sample`
test "spider_cf_write_sample" {
    const allocator = std.testing.allocator;
    const sample = try SpiderConfig.writeSample(allocator);
    defer allocator.free(sample);

    try std.testing.expect(std.mem.startsWith(u8, sample, "#The format of this file is :\n"));
    try std.testing.expect(std.mem.indexOf(u8, sample, "localrootdir = \"mydir\"\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, sample, "#proxyport = 8080\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, sample, "acl = \"begin\"\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, sample, "acl = \"end\"\n") != null);
    try std.testing.expect(
        std.mem.indexOf(u8, sample, "#  rule = \"^http://www\\\\.example\\\\.com/dir/\"") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, sample, "  text/html = \"html,htm\"\n") != null);
    try std.testing.expectEqual(@as(usize, 84), std.mem.count(u8, sample, "\n  "));
    try std.testing.expect(std.mem.endsWith(
        u8,
        sample,
        "deletedextensions = \"asp,cgi,php,php3,phtml\"\n\n",
    ));
}
