# M is the line with every quoted value blanked to the same length (spaces), so a
# client-set header (cf="…", ua="…") cannot plant a " host=" or " uri=" that
# fld finds first; fld finds the key in M and reads the value from the line.
# nginx escapes a '"' inside a logged value (\x22), so the even pieces of a
# split on '"' are exactly the quoted values.
function mask(s,   n,a,i,out){ n=split(s,a,"\""); out=a[1]; for(i=2;i<=n;i++) out=out "\"" ((i%2==0)? sprintf("%" length(a[i]) "s","") : a[i]); return out }
function fld(k,   i,s,e){ i=index(M," " k); if(!i) return ""; s=substr($0,i+length(k)+1); if(substr(s,1,1)=="\""){s=substr(s,2); e=index(s,"\"")} else e=index(s," "); return e? substr(s,1,e-1) : s }
{
  M=mask($0)
  u=fld("uri="); q=index(u,"?"); if(!q) next
  tot_q++
  h=fld("host="); st=fld("status="); ust=fld("ust=")
  o = (ust ~ /^[0-9]/) ? "O" : "E"
  ua=tolower(fld("ua=")); b=(ua ~ /bot|crawl|spider|externalhit|facebook|meta-external|slurp|preview|python|curl|go-http|headless|wget|scan|java\/|libwww|httpclient/) ? "b" : "u"
  ip=fld("cf="); if(ip=="" || ip=="-") ip=fld("client=")
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", h, substr(u,1,q-1), o, st, b, ip, substr(u,q+1)
}
END{ print "extract with_query=" tot_q > "/dev/stderr" }
