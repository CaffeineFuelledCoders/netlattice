namespace Netlattice
{
    internal static class Brand
    {
        public static string Version
        {
            get { var v = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version; return v == null ? "3.1.6" : v.ToString(3); }
        }
    }
}
