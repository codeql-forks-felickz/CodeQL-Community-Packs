public class CharacterGuards
{
    private static void Observe(char value, string label) { }

    public static void Check(char value)
    {
        if (value == 'a')
            Observe(value, "equal to letter");
        else
            Observe(value, "not equal to letter");

        if (value != '8') { }
        else
            Observe(value, "equal to digit on false branch");

        if (value == '.')
            Observe(value, "equal to dot");

        if (value == '/' || value == 'a')
            Observe(value, "possible separator");
    }
}
