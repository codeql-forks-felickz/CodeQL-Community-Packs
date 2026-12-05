using System;
using System.Web;

public class ArrayIndexGuardRegressions
{
    public void NarrowedIndex(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data >= 0 && (byte)data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void NarrowedUnsignedCasts(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if ((byte)data < (byte)array.Length)
            array[data] = 42; // $ Alert
    }

    public void ExcessiveUpperBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data >= 0 && data < array.Length + 1)
            array[data] = 42; // $ Alert
    }

    public void NegativeLowerBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data >= -1 && data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void StrictNegativeLowerBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data > -2 && data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void NegativeEarlyReturn(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data < -1 || data >= array.Length)
            return;
        array[data] = 42; // $ Alert
    }

    public void UnsignedLowerBoundOnly(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if ((uint)data >= 0 && data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void SignedCastOfUnsignedIndex(HttpRequest req)
    {
        uint data = (uint)int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if ((int)data < array.Length)
            array[data] = 42; // $ Alert
    }

    public void UncheckedSecondDimension(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int row = 0;
        int[,] array = new int[5, 5];
        if (row >= 0 && row < array.GetLength(0))
            array[row, data] = 42; // $ Alert
    }

    public void WrongDimension(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[,] array = new int[5, 2];
        if (data >= 0 && data < array.GetLength(0))
            array[0, data] = 42; // $ Alert
    }

    public void TotalLengthIsNotDimensionLength(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[,] array = new int[5, 2];
        if (data >= 0 && data < array.Length)
            array[data, 0] = 42; // $ Alert
    }

    public void ReversedUnsignedUpperBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((uint)array.Length > (uint)data)
            array[data] = 42;
    }

    public void ReversedUnsignedEarlyReturn(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((uint)array.Length <= (uint)data)
            return;
        array[data] = 42;
    }

    public void StrictLowerBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if (data > -1 && data < array.Length)
            array[data] = 42;
    }

    public void WidenedIndex(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((long)data >= 0 && (long)data < array.Length)
            array[data] = 42;
    }

    public void FullWidthUnsignedCasts(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((ulong)data < (ulong)array.Length)
            array[data] = 42;
    }

    public void CheckedDimensions(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[,] array = new int[5, 2];
        if (data >= 0 && data < array.GetLength(1))
            array[0, data] = 42;
    }

    public void ReassignedArray(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data >= 0 && data < array.Length)
        {
            array = new int[1];
            array[data] = 42; // $ Alert
        }
    }

    public void ConditionallyReassignedArray(HttpRequest req, bool replace)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[5];
        if (data >= 0 && data < array.Length)
        {
            if (replace)
                array = new int[1];
            array[data] = 42; // $ Alert
        }
    }

    private int[] values = new int[5];

    public void ReassignedField(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        if (data >= 0 && data < this.values.Length)
        {
            this.values = new int[1];
            this.values[data] = 42; // $ Alert
        }
    }

    public void StableField(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        if (data >= 0 && data < this.values.Length)
            this.values[data] = 42;
    }

    public void SmallUnsignedConversion(HttpRequest req)
    {
        short data = (short)int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[70000];
        if ((ushort)data < (uint)array.Length)
            array[data] = 42; // $ Alert
    }

    public void NestedSmallUnsignedConversion(HttpRequest req)
    {
        short data = (short)int.Parse(req.QueryString["id"]); // $ Source
        int[] array = new int[70000];
        if ((uint)(ushort)data < (uint)array.Length)
            array[data] = 42; // $ Alert
    }

    public void FullWidthUnsignedConversionOfShort(HttpRequest req)
    {
        short data = (short)int.Parse(req.QueryString["id"]);
        int[] array = new int[70000];
        if ((uint)data < (uint)array.Length)
            array[data] = 42;
    }

    public void NonZeroLowerBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[,] array = (int[,])Array.CreateInstance(typeof(int), new[] { 5, 2 }, new[] { 1, 1 });
        if (data >= 0 && data < array.GetLength(0))
            array[data, 1] = 42; // $ Alert
    }

    public void PossiblyNonZeroLowerBound(HttpRequest req, bool nonZero)
    {
        int data = int.Parse(req.QueryString["id"]); // $ Source
        int[,] array;
        if (nonZero)
            array = (int[,])Array.CreateInstance(typeof(int), new[] { 5, 2 }, new[] { 1, 1 });
        else
            array = new int[5, 2];
        if (data >= 0 && data < array.GetLength(0))
            array[data, 1] = 42; // $ Alert
    }

    public void CheckedNonZeroLowerBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[,] array = (int[,])Array.CreateInstance(typeof(int), new[] { 5, 2 }, new[] { 1, 1 });
        if (data >= array.GetLowerBound(0) && data <= array.GetUpperBound(0))
            array[data, 1] = 42;
    }

    public void CheckedNegativeLowerBound(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[,] array = (int[,])Array.CreateInstance(typeof(int), new[] { 5, 2 }, new[] { -5, 1 });
        if (data < array.GetLowerBound(0) || data > array.GetUpperBound(0))
            return;
        array[data, 1] = 42;
    }

    public void UnsignedWithImplicitLengthPromotion(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((uint)data < array.Length)
            array[data] = 42;
    }

    public void ReversedUnsignedWithImplicitLengthPromotion(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if (array.Length > (uint)data)
            array[data] = 42;
    }

    public void UnsignedWithImplicitLengthPromotionEarlyReturn(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((uint)data >= array.Length)
            return;
        array[data] = 42;
    }

    public void UnsignedThenSignedWidening(HttpRequest req)
    {
        int data = int.Parse(req.QueryString["id"]);
        int[] array = new int[5];
        if ((long)(uint)data < (long)array.Length)
            array[data] = 42;
    }
}
